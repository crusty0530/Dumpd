-- +goose Up

CREATE TABLE notes (
    id UUID PRIMARY KEY DEFAULT uuidv7(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title TEXT,
    course TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE strokes (
    id UUID PRIMARY KEY,
    note_id UUID NOT NULL REFERENCES notes(id) ON DELETE CASCADE,
    points JSONB NOT NULL,
    min_x DOUBLE PRECISION NOT NULL,
    min_y DOUBLE PRECISION NOT NULL,
    max_x DOUBLE PRECISION NOT NULL,
    max_y DOUBLE PRECISION NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ

    CHECK (min_x <= max_x AND min_y <= max_y)
);

CREATE INDEX notes_user_id_updated_at_idx ON notes (user_id, updated_at DESC);
CREATE INDEX strokes_note_id_active_idx ON strokes (note_id) WHERE deleted_at IS NULL;

-- +goose Down

DROP TABLE strokes;
DROP TABLE notes;