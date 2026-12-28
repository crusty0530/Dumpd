package notes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

// defines the feilds for a note
type Note struct {
	ID        pgtype.UUID `db:"id"`
	UserID    pgtype.UUID `db:"user_id"`
	Title     *string     `db:"title"`
	Course    *string     `db:"course"`
	CreatedAt time.Time   `db:"created_at"`
	UpdatedAt time.Time   `db:"updated_at"`
}

// defines the feilds for a stroke
type Stroke struct {
	ID        pgtype.UUID     `db:"id"`
	NoteID    pgtype.UUID     `db:"note_id"`
	Points    json.RawMessage `db:"points"`
	MinX      float64         `db:"min_x"`
	MinY      float64         `db:"min_y"`
	MaxX      float64         `db:"max_x"`
	MaxY      float64         `db:"max_y"`
	CreatedAt time.Time       `db:"created_at"`
	DeletedAt *time.Time      `db:"deleted_at"`
}

// defines the feilds for note changes
type NoteChanges struct {
	Added    []Stroke
	Erased   []pgtype.UUID
	Restored []pgtype.UUID
}

type Repository struct {
	pool *pgxpool.Pool
}

// creates a new note repository
func NewRepository(pool *pgxpool.Pool) *Repository {
	return &Repository{pool: pool}
}

var (
	ErrNoteNotFound = errors.New("note not found")
)

const createNoteQuery = `INSERT INTO notes (user_id, title, course)
						VALUES ($1, $2, $3)
						RETURNING id, user_id, title, course, created_at, updated_at;`

// CreateNote creates a new note with the given user id, title, and course
func (r *Repository) CreateNote(ctx context.Context, userID pgtype.UUID, title *string, course *string) (Note, error) {
	var note Note
	err := r.pool.QueryRow(ctx, createNoteQuery, userID, title, course).Scan(&note.ID, &note.UserID, &note.Title, &note.Course, &note.CreatedAt, &note.UpdatedAt)

	if err != nil {
		return Note{}, fmt.Errorf("creating note: %w", err)
	}

	return note, nil
}

const listNotesForUserQuery = `SELECT id, user_id, title, course, created_at, updated_at FROM notes
								WHERE user_id = $1 ORDER BY updated_at DESC LIMIT $2;`

// ListNotesForUser searches and lists a number of notes associated with the given user id
func (r *Repository) ListNotesForUser(ctx context.Context, userID pgtype.UUID, limit int) ([]Note, error) {
	rows, err := r.pool.Query(ctx, listNotesForUserQuery, userID, limit)
	if err != nil {
		return nil, fmt.Errorf("finding notes by user id: %w", err)
	}

	notes, err := pgx.CollectRows(rows, pgx.RowToStructByName[Note])
	if err != nil {
		return nil, fmt.Errorf("scanning notes into list: %w", err)
	}

	return notes, nil
}

const findNoteQuery = `SELECT id, user_id, title, course, created_at, updated_at FROM notes
						WHERE id = $1 AND user_id = $2;`

// FindNote searches and returns the note with the given id and user id
func (r *Repository) FindNote(ctx context.Context, noteID pgtype.UUID, userID pgtype.UUID) (Note, error) {
	var note Note
	err := r.pool.QueryRow(ctx, findNoteQuery, noteID, userID).Scan(&note.ID, &note.UserID, &note.Title, &note.Course, &note.CreatedAt, &note.UpdatedAt)

	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Note{}, ErrNoteNotFound
		}

		return Note{}, fmt.Errorf("find note: %w", err)
	}

	return note, nil
}

const listStrokesQuery = `SELECT id, note_id, points, min_x, min_y, max_x, max_y, created_at, deleted_at FROM strokes
							WHERE note_id = $1 AND deleted_at IS NULL ORDER BY id;`

// ListStrokes returns the list of strokes in a given note
func (r *Repository) ListStrokes(ctx context.Context, noteID pgtype.UUID) ([]Stroke, error) {
	rows, err := r.pool.Query(ctx, listStrokesQuery, noteID)
	if err != nil {
		return nil, fmt.Errorf("finding strokes by note id: %w", err)
	}

	strokes, err := pgx.CollectRows(rows, pgx.RowToStructByName[Stroke])
	if err != nil {
		return nil, fmt.Errorf("scanning strokes into list: %w", err)
	}

	return strokes, nil
}

const (
	checkNoteOwnerQuery = `SELECT 1 FROM notes WHERE id = $1 AND user_id = $2;`
	insertStrokeQuery   = `INSERT INTO strokes (id, note_id, points, min_x, min_y, max_x, max_y)
							VALUES($1, $2, $3, $4, $5, $6, $7)
							ON CONFLICT (id) DO NOTHING;`
	eraseStrokesQuery = `UPDATE strokes SET deleted_at = now()
						WHERE note_id = $1 AND id = ANY($2) AND deleted_at IS NULL;`
	restoreStrokesQuery = `UPDATE strokes SET deleted_at = NULL
							WHERE note_id = $1 AND id = ANY($2);`
	touchNoteQuery = `UPDATE notes SET updated_at = now() WHERE id = $1;`
)

// SaveChanges updates the database with an changes on a given note
func (r *Repository) SaveChanges(ctx context.Context, noteID pgtype.UUID, userID pgtype.UUID, changes NoteChanges) error {
	tx, err := r.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("starting transaction: %w", err)
	}

	defer func() { _ = tx.Rollback(ctx) }()

	var exists int
	err = tx.QueryRow(ctx, checkNoteOwnerQuery, noteID, userID).Scan(&exists)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNoteNotFound
	}
	if err != nil {
		return fmt.Errorf("checking note owner: %w", err)
	}

	for _, stroke := range changes.Added {
		if _, err := tx.Exec(ctx, insertStrokeQuery, stroke.ID, noteID, stroke.Points, stroke.MinX, stroke.MinY, stroke.MaxX, stroke.MaxY); err != nil {
			return fmt.Errorf("adding stroke: %w", err)
		}
	}

	if len(changes.Erased) > 0 {
		if _, err := tx.Exec(ctx, eraseStrokesQuery, noteID, changes.Erased); err != nil {
			return fmt.Errorf("erasing strokes: %w", err)
		}
	}

	if len(changes.Restored) > 0 {
		if _, err := tx.Exec(ctx, restoreStrokesQuery, noteID, changes.Restored); err != nil {
			return fmt.Errorf("restoring strokes: %w", err)
		}
	}

	if _, err := tx.Exec(ctx, touchNoteQuery, noteID); err != nil {
		return fmt.Errorf("touching note: %w", err)
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("committing changes: %w", err)
	}

	return nil
}
