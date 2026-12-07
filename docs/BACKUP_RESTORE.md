# MongoDB backup and restore

Use a dedicated MongoDB database and credentials restricted to that database. Store backups encrypted, access-controlled, and separate from the application host. Define retention and recovery objectives with the project owner; this repository has no production backup schedule or retention policy configured.

For MongoDB Database Tools, create a backup to a protected folder:

```bat
mongodump --uri="%MONGODB_URI%" --archive="nexora-backup.archive" --gzip
```

Restore into a **separate empty test database first**, then verify users, scans, indexes, and application login/history/report behavior:

```bat
mongorestore --uri="%MONGODB_TEST_URI%" --archive="nexora-backup.archive" --gzip --drop
```

`--drop` deletes collections in the destination database. Never point this restore command at production unless a separately reviewed recovery procedure explicitly calls for it. Keep the original backup immutable and verify the restored dataset before switching traffic.

These commands are documentation only; no backup or restore was run because no MongoDB URI was configured. The code changes in this update add an optional antivirus metadata field and the `UNKNOWN` verdict without deleting or rewriting existing records. The optional `tokenVersion` field defaults to zero for existing users; logout increments it to invalidate sessions. Mongoose may create declared indexes on connection; verify index changes on a staging copy first.
