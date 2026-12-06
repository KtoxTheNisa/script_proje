package dbstore

import (
	"database/sql"
	"fmt"
)

func FindUserByHandle(db *sql.DB, handle string) (*sql.Rows, error) {
	query := fmt.Sprintf("SELECT id, email FROM users WHERE handle = '%s'", handle)
	return db.Query(query)
}
