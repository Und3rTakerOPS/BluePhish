import sqlite3
from typing import Callable


def backfill_username_hash(
    conn: sqlite3.Connection,
    normalizer: Callable[[str], str],
    batch_size: int = 1000,
) -> int:
    total_updated = 0
    last_id = 0

    while True:
        rows = conn.execute(
            """
            SELECT id, username
            FROM logins
            WHERE (username_hash IS NULL OR username_hash = '')
              AND id > ?
            ORDER BY id ASC
            LIMIT ?
            """,
            (last_id, batch_size),
        ).fetchall()

        if not rows:
            break

        updates = []
        for row in rows:
            row_id = int(row["id"])
            username = str(row["username"] or "")
            updates.append((normalizer(username), row_id))

        conn.executemany(
            "UPDATE logins SET username_hash = ? WHERE id = ?",
            updates,
        )

        total_updated += len(updates)
        last_id = int(rows[-1]["id"])

    return total_updated
