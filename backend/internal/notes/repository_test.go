package notes

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/crusty0530/Dumpd/internal/platform/database"
	"github.com/jackc/pgx/v5/pgtype"
)

func openTestRepository(t *testing.T) (*Repository, pgtype.UUID, pgtype.UUID) {
	t.Helper()

	dbURL := os.Getenv("TEST_DATABASE_URL")
	if dbURL == "" {
		t.Skip("TEST_DATABASE_URL is not set")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pool, err := database.Connect(ctx, dbURL)
	if err != nil {
		t.Fatalf("connect to test database: %v", err)
	}
	t.Cleanup(pool.Close)

	if _, err := pool.Exec(context.Background(), "TRUNCATE TABLE users CASCADE"); err != nil {
		t.Fatalf("clean test users: %v", err)
	}
	t.Cleanup(func() {
		if _, err := pool.Exec(context.Background(), "TRUNCATE TABLE users CASCADE"); err != nil {
			t.Errorf("clean test users: %v", err)
		}
	})

	var ownerID, otherID pgtype.UUID
	err = pool.QueryRow(context.Background(),
		"INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
		"notes_owner", "notes-owner@example.com", "test-hash").Scan(&ownerID)
	if err != nil {
		t.Fatalf("create note owner: %v", err)
	}
	err = pool.QueryRow(context.Background(),
		"INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
		"notes_other", "notes-other@example.com", "test-hash").Scan(&otherID)
	if err != nil {
		t.Fatalf("create other user: %v", err)
	}

	return NewRepository(pool), ownerID, otherID
}

func createTestNote(t *testing.T, repository *Repository, userID pgtype.UUID, title string) Note {
	t.Helper()
	note, err := repository.CreateNote(context.Background(), userID, &title, nil)
	if err != nil {
		t.Fatalf("create note %q: %v", title, err)
	}
	return note
}

func testStrokeID(sequence uint64) pgtype.UUID {
	var id pgtype.UUID
	millis := uint64(1_700_000_000_000) + sequence
	for i := 5; i >= 0; i-- {
		id.Bytes[i] = byte(millis)
		millis >>= 8
	}
	id.Bytes[6] = 0x70
	id.Bytes[7] = byte(sequence >> 8)
	id.Bytes[8] = 0x80
	id.Bytes[9] = byte(sequence)
	id.Valid = true
	return id
}

func addedStroke(id pgtype.UUID, points string, minX, minY, maxX, maxY float64) Stroke {
	return Stroke{
		ID:     id,
		Points: json.RawMessage(points),
		MinX:   minX,
		MinY:   minY,
		MaxX:   maxX,
		MaxY:   maxY,
	}
}

func TestCreateNote(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	title, course := "Calculus notes", "MATH 201"

	note, err := repository.CreateNote(context.Background(), ownerID, &title, &course)
	if err != nil {
		t.Fatalf("CreateNote returned an unexpected error: %v", err)
	}
	if !note.ID.Valid {
		t.Error("CreateNote returned an invalid ID")
	}
	if note.Title == nil || *note.Title != title {
		t.Errorf("title = %v, want %q", note.Title, title)
	}
	if note.Course == nil || *note.Course != course {
		t.Errorf("course = %v, want %q", note.Course, course)
	}
	if note.CreatedAt.IsZero() || note.UpdatedAt.IsZero() {
		t.Errorf("timestamps were not set: created_at=%v updated_at=%v", note.CreatedAt, note.UpdatedAt)
	}

	emptyNote, err := repository.CreateNote(context.Background(), ownerID, nil, nil)
	if err != nil {
		t.Fatalf("CreateNote with nil fields: %v", err)
	}
	if emptyNote.Title != nil || emptyNote.Course != nil {
		t.Errorf("nil fields came back as title=%v course=%v, want both nil", emptyNote.Title, emptyNote.Course)
	}
}

func TestCreateNoteRejectsUnknownUser(t *testing.T) {
	repository, _, _ := openTestRepository(t)
	unknownID := pgtype.UUID{Bytes: [16]byte{99}, Valid: true}

	_, err := repository.CreateNote(context.Background(), unknownID, nil, nil)
	if err == nil {
		t.Fatal("CreateNote returned no error for an unknown user")
	}
}

func TestListNotesForUserFiltersOrdersLimitsAndReturnsEmpty(t *testing.T) {
	repository, ownerID, otherID := openTestRepository(t)
	ctx := context.Background()

	oldest := createTestNote(t, repository, ownerID, "oldest")
	middle := createTestNote(t, repository, ownerID, "middle")
	newest := createTestNote(t, repository, ownerID, "newest")
	createTestNote(t, repository, otherID, "other user's note")

	base := time.Now().Add(-3 * time.Minute)
	for i, note := range []Note{oldest, middle, newest} {
		updatedAt := base.Add(time.Duration(i) * time.Minute)
		if _, err := repository.pool.Exec(ctx, "UPDATE notes SET updated_at = $1 WHERE id = $2", updatedAt, note.ID); err != nil {
			t.Fatalf("set note update time: %v", err)
		}
	}

	if err := repository.SaveChanges(ctx, oldest.ID, ownerID, NoteChanges{}); err != nil {
		t.Fatalf("touch oldest note: %v", err)
	}

	notes, err := repository.ListNotesForUser(ctx, ownerID, 10)
	if err != nil {
		t.Fatalf("ListNotesForUser returned an unexpected error: %v", err)
	}
	if len(notes) != 3 {
		t.Fatalf("got %d notes, want 3", len(notes))
	}
	wantOrder := []pgtype.UUID{oldest.ID, newest.ID, middle.ID}
	for i, note := range notes {
		if note.UserID != ownerID {
			t.Errorf("note %v belongs to %v, want only user %v", note.ID, note.UserID, ownerID)
		}
		if note.ID != wantOrder[i] {
			t.Errorf("note at index %d = %v, want %v", i, note.ID, wantOrder[i])
		}
	}

	limited, err := repository.ListNotesForUser(ctx, ownerID, 2)
	if err != nil {
		t.Fatalf("ListNotesForUser with limit: %v", err)
	}
	if len(limited) != 2 || limited[0].ID != oldest.ID || limited[1].ID != newest.ID {
		t.Errorf("limited notes = %v, want the two most recently updated notes", limited)
	}

	empty, err := repository.ListNotesForUser(ctx, testUserWithoutNotes(t, repository), 10)
	if err != nil {
		t.Fatalf("ListNotesForUser for user without notes: %v", err)
	}
	if len(empty) != 0 {
		t.Errorf("got %d notes for a user without notes, want 0", len(empty))
	}
}

func testUserWithoutNotes(t *testing.T, repository *Repository) pgtype.UUID {
	t.Helper()
	var id pgtype.UUID
	err := repository.pool.QueryRow(context.Background(),
		"INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id",
		"notes_empty", "notes-empty@example.com", "test-hash").Scan(&id)
	if err != nil {
		t.Fatalf("create user without notes: %v", err)
	}
	return id
}

func TestFindNoteScopesByOwner(t *testing.T) {
	repository, ownerID, otherID := openTestRepository(t)
	note := createTestNote(t, repository, ownerID, "private note")
	createTestNote(t, repository, otherID, "someone else's note")

	found, err := repository.FindNote(context.Background(), note.ID, ownerID)
	if err != nil {
		t.Fatalf("FindNote returned an unexpected error: %v", err)
	}
	if found.ID != note.ID || found.UserID != ownerID || found.Title == nil || *found.Title != "private note" {
		t.Errorf("FindNote returned %+v, want note %+v", found, note)
	}

	if _, err := repository.FindNote(context.Background(), note.ID, otherID); !errors.Is(err, ErrNoteNotFound) {
		t.Errorf("FindNote for another user error = %v, want %v", err, ErrNoteNotFound)
	}
	if _, err := repository.FindNote(context.Background(), testStrokeID(999), ownerID); !errors.Is(err, ErrNoteNotFound) {
		t.Errorf("FindNote for unknown ID error = %v, want %v", err, ErrNoteNotFound)
	}
}

func TestListStrokesFiltersOrdersAcrossBatchesAndRoundTripsValues(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	note := createTestNote(t, repository, ownerID, "stroke note")
	ctx := context.Background()

	var expectedIDs []pgtype.UUID
	for batch := uint64(0); batch < 3; batch++ {
		id := testStrokeID(batch + 1)
		expectedIDs = append(expectedIDs, id)
		points := `[{"x":12.375,"y":-4.5},{"x":0,"y":1.25}]`
		if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{
			Added: []Stroke{addedStroke(id, points, -4.5, 0, 12.375, 1.25)},
		}); err != nil {
			t.Fatalf("add stroke batch %d: %v", batch, err)
		}
	}
	deletedID := testStrokeID(4)
	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{
		Added: []Stroke{addedStroke(deletedID, `[{"x":2,"y":3}]`, 2, 3, 2, 3)},
		Erased: []pgtype.UUID{deletedID},
	}); err != nil {
		t.Fatalf("add and erase stroke: %v", err)
	}
	otherNote := createTestNote(t, repository, ownerID, "other note")
	otherNoteStroke := testStrokeID(5)
	if err := repository.SaveChanges(ctx, otherNote.ID, ownerID, NoteChanges{
		Added: []Stroke{addedStroke(otherNoteStroke, `[{"x":0,"y":0}]`, 0, 0, 0, 0)},
	}); err != nil {
		t.Fatalf("add stroke to other note: %v", err)
	}

	strokes, err := repository.ListStrokes(ctx, note.ID)
	if err != nil {
		t.Fatalf("ListStrokes returned an unexpected error: %v", err)
	}
	if len(strokes) != len(expectedIDs) {
		t.Fatalf("got %d strokes, want %d active strokes", len(strokes), len(expectedIDs))
	}
	for i, stroke := range strokes {
		if stroke.ID != expectedIDs[i] {
			t.Errorf("stroke at index %d = %v, want %v", i, stroke.ID, expectedIDs[i])
		}
		if stroke.NoteID != note.ID {
			t.Errorf("stroke %v belongs to note %v, want %v", stroke.ID, stroke.NoteID, note.ID)
		}
		if stroke.MinX != -4.5 || stroke.MaxX != 12.375 || stroke.MinY != 0 || stroke.MaxY != 1.25 {
			t.Errorf("stroke bounds = (%v, %v, %v, %v), want (-4.5, 0, 12.375, 1.25)",
				stroke.MinX, stroke.MinY, stroke.MaxX, stroke.MaxY)
		}
		var gotPoints, wantPoints []map[string]any
		if err := json.Unmarshal(stroke.Points, &gotPoints); err != nil {
			t.Fatalf("decode stroke points %s: %v", stroke.Points, err)
		}
		if err := json.Unmarshal([]byte(`[{"x":12.375,"y":-4.5},{"x":0,"y":1.25}]`), &wantPoints); err != nil {
			t.Fatalf("decode expected stroke points: %v", err)
		}
		if !reflect.DeepEqual(gotPoints, wantPoints) {
			t.Errorf("stroke points = %v, want %v", gotPoints, wantPoints)
		}
	}

	emptyNote := createTestNote(t, repository, ownerID, "empty strokes")
	emptyStrokes, err := repository.ListStrokes(ctx, emptyNote.ID)
	if err != nil {
		t.Fatalf("ListStrokes for empty note: %v", err)
	}
	if len(emptyStrokes) != 0 {
		t.Errorf("got %d strokes for empty note, want 0", len(emptyStrokes))
	}
}

func TestSaveChangesIdempotencyEraseRestoreAndTimestamp(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	note := createTestNote(t, repository, ownerID, "save changes")
	ctx := context.Background()
	id := testStrokeID(10)
	stroke := addedStroke(id, `[{"x":1,"y":2}]`, 1, 2, 1, 2)
	change := NoteChanges{Added: []Stroke{stroke}}

	if _, err := repository.pool.Exec(ctx, "UPDATE notes SET updated_at = $1 WHERE id = $2", time.Now().Add(-time.Hour), note.ID); err != nil {
		t.Fatalf("set old note timestamp: %v", err)
	}
	if err := repository.SaveChanges(ctx, note.ID, ownerID, change); err != nil {
		t.Fatalf("SaveChanges adding stroke: %v", err)
	}
	if err := repository.SaveChanges(ctx, note.ID, ownerID, change); err != nil {
		t.Fatalf("SaveChanges repeating same batch: %v", err)
	}

	strokes, err := repository.ListStrokes(ctx, note.ID)
	if err != nil {
		t.Fatalf("ListStrokes after adding: %v", err)
	}
	if len(strokes) != 1 || strokes[0].ID != id {
		t.Fatalf("strokes after idempotent add = %v, want one stroke %v", strokes, id)
	}
	var updatedAt time.Time
	if err := repository.pool.QueryRow(ctx, "SELECT updated_at FROM notes WHERE id = $1", note.ID).Scan(&updatedAt); err != nil {
		t.Fatalf("read updated_at: %v", err)
	}
	if !updatedAt.After(note.UpdatedAt) {
		t.Errorf("updated_at = %v, want after initial timestamp %v", updatedAt, note.UpdatedAt)
	}

	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{Erased: []pgtype.UUID{id}}); err != nil {
		t.Fatalf("erase stroke: %v", err)
	}
	strokes, err = repository.ListStrokes(ctx, note.ID)
	if err != nil || len(strokes) != 0 {
		t.Fatalf("ListStrokes after erase = %v, %v; want no strokes", strokes, err)
	}
	var erasedAt time.Time
	if err := repository.pool.QueryRow(ctx, "SELECT deleted_at FROM strokes WHERE id = $1", id).Scan(&erasedAt); err != nil {
		t.Fatalf("read deleted_at: %v", err)
	}
	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{Erased: []pgtype.UUID{id}}); err != nil {
		t.Fatalf("erase already-erased stroke: %v", err)
	}
	var erasedAtAgain time.Time
	if err := repository.pool.QueryRow(ctx, "SELECT deleted_at FROM strokes WHERE id = $1", id).Scan(&erasedAtAgain); err != nil {
		t.Fatalf("read deleted_at after repeated erase: %v", err)
	}
	if !erasedAt.Equal(erasedAtAgain) {
		t.Errorf("deleted_at changed from %v to %v after repeated erase", erasedAt, erasedAtAgain)
	}

	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{Restored: []pgtype.UUID{id}}); err != nil {
		t.Fatalf("restore stroke: %v", err)
	}
	strokes, err = repository.ListStrokes(ctx, note.ID)
	if err != nil || len(strokes) != 1 || strokes[0].ID != id {
		t.Fatalf("ListStrokes after restore = %v, %v; want stroke %v", strokes, err, id)
	}
	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{}); err != nil {
		t.Fatalf("SaveChanges with empty changes: %v", err)
	}
}

func TestSaveChangesRejectsOtherUserWithoutSaving(t *testing.T) {
	repository, ownerID, otherID := openTestRepository(t)
	note := createTestNote(t, repository, ownerID, "owner note")
	id := testStrokeID(20)

	err := repository.SaveChanges(context.Background(), note.ID, otherID, NoteChanges{
		Added: []Stroke{addedStroke(id, `[{"x":1,"y":1}]`, 1, 1, 1, 1)},
	})
	if !errors.Is(err, ErrNoteNotFound) {
		t.Fatalf("SaveChanges error = %v, want %v", err, ErrNoteNotFound)
	}
	strokes, err := repository.ListStrokes(context.Background(), note.ID)
	if err != nil {
		t.Fatalf("ListStrokes after rejected change: %v", err)
	}
	if len(strokes) != 0 {
		t.Errorf("got %d strokes after rejected change, want 0", len(strokes))
	}
}

func TestSaveChangesEraseOnlyAffectsStrokesOnTargetNote(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	target := createTestNote(t, repository, ownerID, "target note")
	source := createTestNote(t, repository, ownerID, "source note")
	id := testStrokeID(30)
	if err := repository.SaveChanges(context.Background(), source.ID, ownerID, NoteChanges{
		Added: []Stroke{addedStroke(id, `[{"x":1,"y":1}]`, 1, 1, 1, 1)},
	}); err != nil {
		t.Fatalf("add source stroke: %v", err)
	}

	if err := repository.SaveChanges(context.Background(), target.ID, ownerID, NoteChanges{
		Erased: []pgtype.UUID{id},
	}); err != nil {
		t.Fatalf("erase stroke ID on another note: %v", err)
	}
	strokes, err := repository.ListStrokes(context.Background(), source.ID)
	if err != nil {
		t.Fatalf("ListStrokes for source note: %v", err)
	}
	if len(strokes) != 1 || strokes[0].ID != id || strokes[0].DeletedAt != nil {
		t.Errorf("source stroke after unrelated erase = %v, want unchanged active stroke", strokes)
	}
}

func TestSaveChangesIsAtomicForInvalidStroke(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	note := createTestNote(t, repository, ownerID, "atomic note")
	validID, invalidID := testStrokeID(40), testStrokeID(41)

	err := repository.SaveChanges(context.Background(), note.ID, ownerID, NoteChanges{
		Added: []Stroke{
			addedStroke(validID, `[{"x":1,"y":1}]`, 0, 0, 1, 1),
			addedStroke(invalidID, `[{"x":2,"y":2}]`, 2, 0, 1, 2),
		},
	})
	if err == nil {
		t.Fatal("SaveChanges returned no error for invalid bounds")
	}
	strokes, listErr := repository.ListStrokes(context.Background(), note.ID)
	if listErr != nil {
		t.Fatalf("ListStrokes after failed transaction: %v", listErr)
	}
	if len(strokes) != 0 {
		t.Errorf("got %d strokes after failed transaction, want none", len(strokes))
	}
}

func TestSaveChangesCascadeDeletes(t *testing.T) {
	repository, ownerID, _ := openTestRepository(t)
	ctx := context.Background()

	note := createTestNote(t, repository, ownerID, "delete note")
	noteStrokeID := testStrokeID(50)
	if err := repository.SaveChanges(ctx, note.ID, ownerID, NoteChanges{
		Added: []Stroke{addedStroke(noteStrokeID, `[{"x":1,"y":1}]`, 1, 1, 1, 1)},
	}); err != nil {
		t.Fatalf("add stroke to deleted note: %v", err)
	}
	if _, err := repository.pool.Exec(ctx, "DELETE FROM notes WHERE id = $1", note.ID); err != nil {
		t.Fatalf("delete note: %v", err)
	}
	var strokeCount int
	if err := repository.pool.QueryRow(ctx, "SELECT count(*) FROM strokes WHERE id = $1", noteStrokeID).Scan(&strokeCount); err != nil {
		t.Fatalf("count strokes after note deletion: %v", err)
	}
	if strokeCount != 0 {
		t.Errorf("found %d stroke rows after deleting note, want 0", strokeCount)
	}

	userNote := createTestNote(t, repository, ownerID, "delete user")
	userStrokeID := testStrokeID(51)
	if err := repository.SaveChanges(ctx, userNote.ID, ownerID, NoteChanges{
		Added: []Stroke{addedStroke(userStrokeID, `[{"x":2,"y":2}]`, 2, 2, 2, 2)},
	}); err != nil {
		t.Fatalf("add stroke to user's note: %v", err)
	}
	if _, err := repository.pool.Exec(ctx, "DELETE FROM users WHERE id = $1", ownerID); err != nil {
		t.Fatalf("delete user: %v", err)
	}
	var noteCount int
	if err := repository.pool.QueryRow(ctx, "SELECT count(*) FROM notes WHERE id = $1", userNote.ID).Scan(&noteCount); err != nil {
		t.Fatalf("count notes after user deletion: %v", err)
	}
	if noteCount != 0 {
		t.Errorf("found %d note rows after deleting user, want 0", noteCount)
	}
	if err := repository.pool.QueryRow(ctx, "SELECT count(*) FROM strokes WHERE id = $1", userStrokeID).Scan(&strokeCount); err != nil {
		t.Fatalf("count strokes after user deletion: %v", err)
	}
	if strokeCount != 0 {
		t.Errorf("found %d stroke rows after deleting user, want 0", strokeCount)
	}
}
