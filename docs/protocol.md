# Protocol

Operations Engine protocol version 1 uses one JSON object per completed
operation. Long-running operations may later add JSON Lines progress events,
but that feature is not implemented yet.

## Response envelope

```json
{
  "protocolVersion": 1,
  "operation": "version",
  "ok": true,
  "result": {},
  "warnings": [],
  "error": null
}
```

| Field | Meaning |
| --- | --- |
| `protocolVersion` | Version of the response contract, independent of the binary version. |
| `operation` | Stable operation identifier. |
| `ok` | Whether the operation completed successfully. |
| `result` | Operation-specific result, or `null` after a failure. |
| `warnings` | Non-fatal machine-readable warnings. |
| `error` | Stable error code, safe message, and optional structured details. |

## Output rules

- Field names use `camelCase`.
- stdout contains protocol output only.
- stderr contains human-oriented diagnostic logs.
- Secret values and raw environment dumps are forbidden in both streams.
- Clients must ignore unknown result fields within a compatible protocol
  version.
- Clients must reject unsupported protocol versions rather than attempting to
  interpret them.
- Operation and warning codes are stable API values, not display text.

## `secretResult`

A response whose `result` carries a value that must reach the caller exactly
once and must never be stored (a one-time login link) sets the top-level
envelope field `"secretResult": true` (the field is absent on every ordinary
response). The rule, which clients must follow:

- Do not persist, log, cache or replay a response with `secretResult: true`.
  Show it once and keep it in memory only.
- The engine splits such a result into a *public* part and a *secret* part
  (`src/secret_result.rs`). Only the public part is written to the transaction
  state, only the public part is returned by an idempotent replay, and
  `operation.status`/`operation.list` can therefore never expose the secret.
  The secret is not written to the audit trail, the change journal or stderr,
  and the response type redacts it in `Debug` output.
- A replay (same idempotency key) succeeds with the stored public fields plus
  `alreadyIssued: true`, no secret, no `secretResult` flag and the warning
  `SECRET_RESULT_ALREADY_ISSUED`. A new secret needs a new idempotency key.

## `site.adminUsers`, `site.adminLogin`

One-time administrator login. Implemented for WordPress (`"cms":
"wordpress"`), Joomla (`"cms": "joomla"`) and Drupal (`"cms": "drupal"`,
through the engine-managed Drush). Other kinds are refused with
`INVALID_INPUT`. `capabilities` lists the supported values in
`features.adminLoginCms`; an engine without that field supports WordPress
only.

Both take `--request-file`, a root-owned JSON plan:
`{"cms","container","root","uid","gid"}` plus, for the login,
`"adminUserId"` and an optional `"ttlSeconds"` (60 to 600, default 300).
For Drupal the plan also needs `"projectRoot"` (where `vendor/bin/drush`
lives; `root` is the public document root, e.g. `.../web`), `"siteUrl"` is
required, and `"ttlSeconds"` is **refused** (`INVALID_INPUT`). `"siteUrl"` (public base URL, `http(s)://host[:port][/path]`, no query,
fragment or credentials) is **required for Joomla** (the engine cannot know
the public address from inside the container) and ignored for WordPress. The
root must lie under a configured content root; the CMS kind comes from the
panel's `site.probe` result.

`site admin-users` is read-only and returns `users: [{id, login}]` for the
`administrator` role (at most 50, `truncated` when there are more). No emails,
no hashes.

`site admin-login` also takes `--request-id` and a **required**
`--idempotency-key`, runs under the per-site resource lock and returns, with
`secretResult: true`: `url`, `adminUserId`, `adminLogin`, `issuedAtUnixSecs`,
`expiresAtUnixSecs`. Errors: `NOT_FOUND` (no such user), `PERMISSION_DENIED`
(not an administrator), `CONFLICT` (10 unexpired links already outstanding, or
another operation in progress).

How it works on WordPress: the engine generates a 244-bit token and keeps it
in memory. The container receives (on stdin, never argv) only the user id, the
expiry and the SHA-256 of the token, and writes a mu-plugin
`wp-content/mu-plugins/wcp-otl-<expiresAt>-<random>.php` as the site user.
That file holds the hash; a request with `?wcp_otl=<token>` is compared with
`hash_equals`, the file is `unlink`ed (atomic: exactly one of several
concurrent requests wins), the administrator is logged in (`wp_login` fires)
and redirected to the dashboard with `no-store` and `Referrer-Policy:
no-referrer`. An expired file deletes itself on its next request, and every
issue removes expired files. Not covered: a site-level two-factor plugin that
only hooks the login form does not run, and the site's own web server access
log records the request line of the spent link (the token is already invalid
by then).

How it works on Joomla: Joomla has neither a CLI login nor a must-use plugin
directory, so the engine writes one minimal, self-deleting entry file
`wcp-otl-<expiresAt>-<random>.php` (0600, tmp + rename, as the site user) into
the Joomla root; the link is `<siteUrl>wcp-otl-...php?wcp_otl=<token>`. The
file holds only the token hash, the expiry, the user id and the absolute
administrator URL. The request is compared with `hash_equals`, the file is
`unlink`ed before Joomla is loaded (atomic: of several concurrent requests
exactly one continues, the rest get a 404, or a 500 if the file vanished while PHP was loading it, never a session), then Joomla's
`AdministratorApplication` is booted and the official `onUserLogin` /
`onUserAfterLogin` events run for the user (`core.login.admin`, blocked users
refused, session forked by the `joomla` user plugin), followed by a redirect
to `<siteUrl>administrator/index.php` with `no-store` and `Referrer-Policy:
no-referrer`. The "administrator" of a Joomla site is an unblocked member of a
group that holds `core.admin` (Super Users); `site.adminUsers` lists exactly
those (found by booting Joomla in CLI with `php -r`, the plan on stdin).
Expired files are removed on the next issue (at most 10 outstanding) or by
their own next request. **Joomla multi-factor authentication is not
bypassed**: a super user with a second factor lands on Joomla's MFA captive
page and must still pass it. Not covered: a web-server rule that blocks
unknown `.php` files in the root, or protection of `/administrator` (HTTP auth,
secret-URL plugins), will stop the link.

How it works on Drupal: nothing is written to the site. The engine runs, as
the site user in the site's container from `projectRoot` (project
`vendor/bin/drush` first, `drush` on `PATH` as fallback; **`DEPENDENCY_UNAVAILABLE`**
when neither exists: run `drupal.installDrush`), a fixed `drush php:eval` that
checks the user (exists, active, uid 1 or a role flagged `is_admin`;
otherwise `NOT_FOUND` / `PERMISSION_DENIED`) and reads
`user.settings:password_reset_timeout`, then `drush user:login --no-browser
--uid=<id> --uri=<siteUrl>`. The returned Drupal reset link
(`/user/reset/<uid>/<timestamp>/<hash>/login`) is the secret. **Honest
limits, reported in the result as `limits`:** `ttlFromSiteSettings` - the link
lives as long as the site's own `password_reset_timeout` (24 h by default), so
`expiresAtUnixSecs` is that real expiry (timestamp + timeout), not a request
TTL; the engine neither changes the site's configuration nor can shorten it
for one link. `singleUseNotRaceSafe` - single use comes from Drupal's own
login timestamp: after one successful open the link no longer works, but
parallel opens before that completes can each get a session (8 simultaneous
opens gave 8 sessions on Drupal 11.4 in testing). Landing is the user's
edit form (Drupal's one-time-login flow), and a site with a two-factor module
that hooks `hook_user_login` may redirect to it. The clients must show these
limits before the link is used.

The panel records only the fact in the change journal
(`site.changeLog.append`, action `cms.adminLogin`, `target` = admin login).

## Version negotiation

Clients should call `version` and `capabilities` before using operations whose
availability depends on the installed engine version. The engine semantic
version describes a release; `protocolVersion` describes the wire contract.
Neither value substitutes for the other.

Protocol-breaking changes require a new protocol version. Adding an optional
result field or a new capability does not necessarily require one.

## `operation.status`

`operation status` accepts exactly one scope selector — `--site-id <uuid>` for
site deploy/rollback, `--database <name>` for `db.restore`, or
`--backup-database <name>` for `backup.createDatabase` — plus
`--request-id <uuid>`. It reads one durable transaction without retrying or
otherwise executing the mutation.
The result mirrors the stored transaction (`operation`, `status`, timestamps,
safe outcome and idempotency key) and adds `active`. For an `IN_PROGRESS`
transaction, `active` is true only when the same request currently owns the
site's kernel-backed mutation lock. `IN_PROGRESS` plus `active: false` is an
interrupted transaction that requires operation-specific recovery; stale lock
file contents alone never make it active. A missing transaction returns
`NOT_FOUND` and never creates a replacement transaction.

## `operation.list`

`operation list` takes exactly one scope selector (`--site-id`, `--database`,
`--backup-database` or `--stack wcp`) and an optional `--limit` (default 20,
clamped to 100). It returns unfinished transactions before terminal ones,
newest first within each group, so newer rejected attempts cannot hide interrupted work. It never
executes or retries a mutation. Each entry carries only
`requestId`, `operation`, `status`, start/finish times, `errorCode`, `active`
and `nextAction`; the stored result, the error message text and the
idempotency key are deliberately omitted. `nextAction` is `none` for a
finished transaction, `wait` while the same request owns the mutation lock and
`manualRecovery` for an interrupted `IN_PROGRESS` transaction without a live
owner. The engine never names an automatic retry for interrupted work. A
scope that never ran a mutation returns an empty list. `unreadable` counts
records that exist but could not be parsed and `truncated` is true when more
readable records exist than were returned. Scanning is limited to 1,000
entries, 1 MiB per transaction and 16 MiB of transaction bytes per request.
Non-regular, oversized, malformed, unsupported-schema and filename/request-ID
mismatched records count as unreadable. `scanTruncated` is true when an entry
or total-byte scan budget is reached: returned entries prioritize unfinished
work and are sorted newest first within each group in the scanned subset,
and may omit other operations. Clients must show
that incompleteness rather than claim a complete or globally newest history.
Old engines may omit `scanTruncated`; clients treat an absent field as false.
If the kernel lock is held but its bounded diagnostic record cannot identify
the owner, the query fails rather than labelling transactions as inactive or
suggesting recovery. Optional recovery-action probes read at most 16 KiB from
a regular checkpoint or creation journal; oversized metadata never advertises
a recovery action.

## `panelState.get`, `panelState.put`, `panelState.retire`

The panel's non-secret settings live on the server, so a second computer sees
them. The server is the source of truth; the panel keeps a cache. The engine
stores the documents and enforces their shape; it never interprets a setting.
Check `capabilities.operations` for `panelState.*` first: an engine without it
has no settings store and the panel must say so, not fall back to local-only
writes.

Storage, below the state root (directories `0700`, files `0600`):

```text
panel-state/
  panel-state.lock       serializes every call
  server.json            settings of the server
  sites/<siteId>.json    settings of one site
  retired/<siteId>.json  a retired site, kept 180 days
  index.json             derived list that links all of them
```

Every document is `{schemaVersion, revision, updatedAt, lastRequestId,
retiredAt?, settings}`. A document with another `schemaVersion`, or one that is
not valid JSON, is **unknown**: `get` and `put` fail (`INTERNAL`, "its state is
unknown") and the engine neither guesses nor overwrites it.

`panel-state get --scope index|server|site|retired [--site-id <uuid>]` is
read-only. The index (`sites`, `retired` with `purgeAfter`, `server`,
`unreadable`) is recomputed from the files on every read, so a torn write never
makes it lie. Anything else answers `{found, document}`.

`panel-state put --request-file <path> --request-id <uuid>` takes a root-owned
request document of at most 128 KiB:

```json
{"scope": "site", "siteId": "<uuid>", "expectedRevision": 0, "settings": {"domain": "example.com"}}
{"scope": "server", "expectedRevision": 3, "settings": {"aiPolicy": {"enabled": true}}}
```

`expectedRevision` is the revision the client read (0 when the document must
not exist). A different stored revision fails with `CONFLICT` and writes
nothing; the client re-reads and shows both versions, the engine never merges.
The same request id again returns the recorded `{revision, updatedAt}` with
`replayed: true`. Site settings are a closed shape (`domain`, `environment`,
`notes`, `database`, `nodeDeploy`, `smokeUrls`, `valkeySlot`); server settings
allow `resourceAlerts`, `aiPolicy` and `serviceConfigs` as bounded JSON. An
unknown field, an over-long value, a secret-looking name (`password`, `token`,
`database_url` and the other words the journal refuses) or a stored document
over 128 KiB is refused, never rewritten or cut. A site `put` also removes that
site's retired copy.

`panel-state retire --site-id <uuid> --request-id <uuid>` moves a site document
to `retired/` (written first, then the active file removed, so an interruption
leaves both and a retry finishes). Retiring a site that has no document answers
`retired: false`. A retired document is removed by the next `put` or `retire`
once it is 180 days old; there is no timer because the engine is not a daemon,
and a document that cannot be read is never removed.

### Backup jobs in the server settings

`settings.backupJobs` of the server document is a map from a stable job id (chosen by
the panel, `[A-Za-z0-9][A-Za-z0-9._-]*`, at most 64) to one remote backup job: `name`,
`jobType` (`db` or `files`), optional `dbType` (`mariadb`/`postgres`), `database`,
absolute `path` and `excludePatterns`, `remoteName` (an rclone remote's name only),
`bucket`, `prefix`, `schedule` (five cron fields), `localRetentionDays` and
`remoteRetentionDays` (at most 3650) and `enabled`. At most 100 jobs; the cloud
credentials are never part of a job. `capabilities` advertises it as
`features.panelStateBackupJobs`; an engine without it rejects the key, so clients
send `backupJobs` only when the feature is `true`.

### Per-user settings and configuration history

`panel-state get --scope user --user <name>` and a `put` request with
`{"scope": "user", "user": "<name>", "expectedRevision": n, "settings": {...}}`
keep one SSH user's preferences in `users/<name>.json` with the same revision,
conflict and replay rules as the other documents. `settings` is the closed set
`aiDiagnosticsMaxBundleKb` and `aiDiagnosticsMaxOutputKb` (1 to 65536) and
`wpPluginFreshnessCheck` (boolean); the index lists the users. The user name
(lowercase letters, digits, `_`, `-`, `.`, at most 32 bytes, starting with a letter
or `_`) is a label the client sends. It separates people's settings; it is not an
authenticated identity and protects nobody's file from another panel client.

`panel-state history-append --request-file <path> --request-id <uuid>` takes
`{"user", "kind", "key", "at", "content"}` (`kind`: `siteConfig`, `compose` or
`stackDeploy`; `key`: a file or stack name, `[A-Za-z0-9._-]`, at most 128; `at`:
the Unix time of the change; `content`: at most 64 KiB) and stores it under
`history/<user>/<kind>.json` (0700/0600). The entry id is the SHA-256 of kind, key,
`at` and content, each followed by a NUL byte; an id that is already there is not
added again (`added: false`), so history from two computers is simply the union.
Only the newest 50 entries of a key are kept, and an entry older than all of them
is not stored. Content with a secret-looking assignment (`password=...`,
`token: ...`) is refused, and a history file that cannot be read fails the call
(unknown) instead of being overwritten. `panel-state history-list --user
<name> --kind <kind> [--key <key>] [--limit <n>]` is read-only, answers newest
first, at most 200 (`truncated` says more exist).

## `site.changeLog.append`, `site.changeLog.list`

The change journal answers "who changed what on which site, when, with which
result". The engine is the source of truth; the panel appends its own events
and reads the list. `capabilities` advertises it as `features.changeLog`.

`change-log append` takes `--actor`, `--action`, `--result` and optional
`--site`, `--subsite`, `--environment` (`production`, `staging` or
`development`), `--operation-id`, `--target`, `--error-code`, `--summary`, plus `--request-id`
(canonical UUID, becomes the entry id) and an optional `--idempotency-key`.
The engine assigns `seq` (strictly increasing, the pagination cursor), the
time (`atUnixSecs`, engine clock) and `source: "api"`. A retry with the same
request id or idempotency key returns the stored entry with `replayed: true`
and writes nothing; the check covers the recent tail of the active segment.

Validation is closed and server-side, and a rejected value is never echoed:

- `action` is `namespace.name[.name[.name]]` with a namespace from a closed set
  (`agent auth backup cms compose cron db docker drupal engine file ingress
  joomla laravel moodle nextcloud node panel runtime site stack system tool
  wordpress`) and camelCase
  segments, at most 64 characters (`cms.adminLogin`, `wordpress.updateCore`).
- `result` is `ok`, `failed`, `denied` or `cancelled`; `errorCode` is
  `UPPER_SNAKE_CASE` (at most 48).
- `actor`, `site`, `operationId` and `target` are short identifiers (at most
  64 characters of `A-Za-z0-9._-`, plus `@:+` for actor/target and `:` for
  operation id) with no run of 40 or more opaque characters. `target` is the
  thing acted on, for example an admin user name; it can never hold a link.
- `summary` is optional free text of at most 200 characters, rejected when it
  contains a URL (`://`, `www.`), a query pair (`?x=`), a secret-looking word
  followed by `=` or `:` (password, token, secret, apikey, authorization,
  cookie, nonce, signature, ...), a bearer value, a PEM header, a well-known
  token prefix (`eyJ`, `AKIA`, `ghp_`, ...), a run of 32 or more base64/hex
  characters or a control character.

Never put secrets or one-time login links in any field. For a one-time admin
login the journal records only the fact (`cms.adminLogin`) and the admin user
(`target`), never the link.

`change-log list` is read-only and returns the newest entries first. Filters:
`--site`, `--subsite`, `--environment`, `--since <unix secs>`, `--action-prefix`, `--result`, `--source`
(`api` or `engine`), `--limit` (default 50, clamped to 200) and
`--before-seq` (the previous page's `nextCursor`). The result is `entries`,
`nextCursor` (absent on the last page) and `skipped` (stored lines that could
not be parsed). A journal that was never written is an empty list.

Storage is `<stateRoot>/journal/` (`0700`, root-owned): `events.jsonl` (the
active JSON Lines segment) and rotated `events.<lastSeq>.jsonl` segments, all
`0600`. Appends and reads serialize on `journal.lock` (`flock`, waits up to 3
seconds, then `CONFLICT`). A segment rotates at 2 MiB, at most 10 rotated
segments are kept and a rotated segment untouched for 400 days is removed.
A torn last line after a crash is skipped by readers and does not swallow the
next entry.

The engine journals its own operations (`source: "engine"`, `actor:
"engine"`, the request id as entry id and `operationId`) for the ones whose
identity is on the command line: `site.deploy`, `site.rollback`,
`site.renameManifest`, `site.unenroll`, `releases.prune` (delete only),
`engine.install` and `engine.rollback`. The write is best effort and never changes the operation's
response; an operation rejected as `INVALID_INPUT` is not journaled. Other
mutating operations are not journaled yet (they name their target in a
request file or by domain, and need their own secret-free way to name the
site); they are listed in the CMS-core design notes as a follow-up.

## `releases.prune`

Deletes old release directories of an engine-deployed site
(`sites/<siteId>/releases/<releaseId>`), in two steps:
`ops-engine site prune-releases --site-id <uuid> [--confirm <releaseId>]...
--request-id <uuid> [--idempotency-key <key>]`.

- **Preview** (no `--confirm`): `result.candidates` lists the old releases a
  delete may remove (`releaseId`, `modifiedAtUnixSecs`, `sizeBytes`, `null`
  when it could not be measured), `result.kept` names every other release with
  its reason (`active`, `newest`, `rollback`), `ignoredEntries` counts entries
  that are not release directories, `totalBytes` sums the candidates. Nothing
  is changed and nothing is journaled.
- **Delete** (one `--confirm` per directory, the exact canonical release name,
  at most 100): removes exactly those directories. It recomputes the plan
  under the site's mutation lock and refuses the whole request (`CONFLICT`,
  nothing removed) when any confirmed directory is not an old release. A
  confirmed directory that is already gone is reported in `alreadyAbsent`, so a
  repeat succeeds; the same idempotency key replays the recorded result.

Never a candidate: the release `current` points at, the newest `keepReleases`
releases (an optional integer 1 to 100 in the site manifest, default 5; deploy
and rollback use the same value for their own retention, ordered by the
directory's modification time), every release a deploy or rollback checkpoint
still names (its target and the release that was current before it, the
rollback target), and anything that is not a canonical-UUID directory (other
names, symlinks, files; they are only counted).

It refuses with `CONFLICT` and changes nothing when a deploy or rollback is in
progress or unfinished, when the site lock is held, when `current` is missing,
is not a `releases/<id>` link or names a release that is not on disk, when a
checkpoint cannot be read, or when `sites`, the site directory or `releases`
is a symlink. The releases directory is reached one no-follow step at a time
and entries are only handled by name inside it; sizes are measured without
following links, and a link inside a release is removed as a link. The
transaction record and audit entry carry no paths or secrets; the change
journal gets one `releases.prune` entry per delete.

## `ingress.applyAdminPaths`

Restricts one domain's sensitive admin paths to an IP allowlist, to Basic auth, to both at once, and/or under a per-path rate limit, or removes the restriction. Request file: `{"domain":"example.com","restriction":null}` removes it; otherwise `restriction` is `{"kind","paths":[<catalog ids>],"ips":[<ip or cidr>],"username","passwordHash":"<bcrypt>","rateLimit":{"maxHits":3-10000,"windowMinutes":1-60,"banMinutes":1-1440}}` where at least one of `ips`, the `username`/`passwordHash` pair and `rateLimit` is present. The old `mode` field is still accepted (and checked against the fields). `features.adminPathsCombined` tells a client the engine takes the combined form and `rateLimit`; without it exactly one control is accepted. With both an allowlist and Basic auth, an address outside the allowlist gets 403 before it is asked for a password. The rate limit is not a Caddy directive: the header carries it with the expanded path patterns and the `bruteforce-guard` agent (2.1.0 or newer) bans an address that makes more than `maxHits` non-static requests to those paths within `windowMinutes`, through `ingress.applyBans` (jail `admin_paths`). The catalog (kinds `wordpress`, `drupal`, `joomla`, `emdash`, `laravel`; ids such as `login`, `admin`, and `api` for EmDash's administration API) is advertised in `features.adminPaths` of `capabilities`, with the public exceptions it keeps open (WordPress `admin-ajax.php`, `admin-post.php`). The engine maps ids to paths, so a request cannot inject a matcher.

It writes `bans/admin-<domain>.caddy`, which every route already imports through `bans/*.caddy` (the same file family as `ingress.applyBans`), with a `host <domain>` matcher so it affects only that site. The file is validated, swapped in, reloaded, and put back if the reload refuses it. An allowlist answers 403 to every other address, Basic auth answers 401; an empty allowlist is refused (it would lock everyone out). Only a bcrypt hash is accepted (use `frankenphp hash-password`); it is written to the file and never returned, logged or recorded, and the file header (`# wcp-admin-paths {json}`) carries the settings without it so a client can read them back. Removal restores normal access; removing an absent restriction reports `changed: false` after a confirming reload.

## `cron.installTab`

`cron install-tab` atomically replaces a complete crontab with an optimistic
SHA-256 guard. The optional `--user` selects a named host account; it is a
strictly validated identifier and is passed to `crontab` as separate `-u` and
value arguments. Transactions and locks are scoped per target user.

## `permissions.fixOwnership`

`permissions fix-ownership` accepts `--owners-file`, `--request-id`, and an
optional `--idempotency-key`. The owners file is root-owned JSON:

```json
{
  "default": { "root": "/var/www", "uid": 33, "gid": 33 },
  "targets": [
    { "root": "/var/www/example.com", "uid": 10001, "gid": 10001 }
  ]
}
```

The default root must exactly match a configured `contentRoot`; every target
must be a non-overlapping strict descendant. The engine repairs each target,
then repairs the default tree while excluding those targets. It stays on each
root's filesystem, skips symbolic links, and applies ownership with
`AT_SYMLINK_NOFOLLOW`. The result reports `processedRoots`, `repairedEntries`,
and `completedAtUnixSecs`. Request and result are persisted in the engine's
transaction/audit trail.

## `permissions.fixWorldWritable`

`permissions fix-world-writable` accepts `--root`, `--request-id`, and an
optional `--idempotency-key`. The root must exactly match a configured
`contentRoot`. The engine walks regular files and directories without crossing
mount points or following symbolic links, removes only the world-write bit, and
preserves every other mode bit. The result reports `processedRoots`,
`hardenedEntries`, and `completedAtUnixSecs`; transaction and audit behavior is
the same as for ownership repair.

## `dbTool.converge`

`db tool-converge` accepts a root-owned JSON plan selecting exactly
`phpMyAdmin|adminer` and `install|start|stop`. Install additionally requires a
validated domain and supports the allowlisted `mariadb|postgresql` Adminer
default. An optional `databaseService` picks the Compose service the tool
connects to from a closed set per database type: `mariadb-11|mariadb-13`, and
`postgres-18|postgres-19` for PostgreSQL (the default is `postgres-18`); any
other value is `INVALID_INPUT`. The Adminer container carries the chosen
service in the label `wcp.adminer.database-service`. Container names, images (version plus manifest digest), networks,
restart policy, security options, labels, ports, and environment keys are fixed
by the engine and never accepted as caller-provided command fragments.

## `dbTool.remove`

`db tool-remove` accepts a root-owned JSON plan selecting `phpMyAdmin|adminer`
and an optional validated domain. When a route exists, the engine atomically
moves it outside Caddy's import glob, validates and reloads the remaining
configuration, and only then removes the fixed container. A failed container
removal restores the route and reloads Caddy before returning failure.

## `db.provisionMariaDb`

`db provision-mariadb` accepts a root-owned, non-group/world-writable JSON
request file plus `--request-id` and optional `--idempotency-key`. It may create
or ensure a database, create or ensure a user, and independently grant access
to an existing validated database. At least one action is required.

The root password and generated SQL are delivered to a fixed MariaDB client
command over stdin; neither appears in host process argv, protocol envelopes,
audit records, or subprocess diagnostics.

## `db.dropMariaDb`

`db drop-mariadb` accepts a root-owned JSON request containing a validated
container name, database identifier and MariaDB root password. The system
schemas `mysql`, `information_schema`, `performance_schema` and `sys` are
rejected case-insensitively. The password and generated `DROP DATABASE`
statement travel only over stdin. Per-database mutation state provides
locking, idempotent replay and an append-only audit record.

## `db.export`

`db export` accepts a root-owned JSON request containing the database type,
validated database/container identifiers and root credential. It invokes only
the fixed MariaDB or PostgreSQL dump argv and returns UTF-8 SQL in the result.
The response is capped at 64 MiB and the subprocess at five minutes; truncated,
failed or non-UTF-8 output is rejected rather than returned as a partial dump.

## `db.dropMariaDbUser`

`db drop-mariadb-user` accepts a root-owned JSON request containing a validated
container name, MariaDB account name, host and root password. The engine
rejects `root`, `mysql`, `mariadb.sys` and `healthcheck` accounts
case-insensitively. The password and generated `DROP USER` statement travel
only over stdin; the account name and host contain no SQL quoting characters.
Each `user@host` account has an independent mutation lock, idempotency state
and audit trail.

## `db.ensureReadonlyUser` and `db.revokeReadonlyUser`

`db ensure-readonly-user` accepts a root-owned JSON request
`{container, rootPassword, database, rotate?}` and maintains a SELECT-only
MariaDB account on one database. The database must exist and must not be
`mysql`, `information_schema`, `performance_schema` or `sys`
(case-insensitive). The account is `ro_<database>@localhost`; when that is
longer than 32 characters it is a prefix followed by `_` and eight hex digits
of the SHA-256 of the database name. The host is always `localhost`.

The engine creates the account if missing (`CREATE USER IF NOT EXISTS`),
sets a freshly generated 32-character alphanumeric password when the account
was just created or `rotate` is `true` (`ALTER USER`), and on every run
re-asserts `GRANT SELECT ON <database>.*` (underscores escaped, so no other
database matches) `WITH MAX_QUERIES_PER_HOUR 600 MAX_UPDATES_PER_HOUR 0
MAX_USER_CONNECTIONS 2`, then `FLUSH PRIVILEGES`. The password is never taken
from the request. It is returned once as a `secretResult` (`password` next to
`username`, `host`, `database`, `created`, `passwordIssued: true`, `limits`).
If the account exists and `rotate` is false, the result has
`passwordIssued: false` and no password. An idempotent replay returns the
stored public record with `alreadyIssued: true` and never a password. If the
statements fail on an account the request created, the account is dropped
again. The root password and all SQL travel only over stdin; neither the
password nor any SQL is stored in state, audit or errors.

`db revoke-readonly-user` accepts `{container, rootPassword, database}` and
runs `DROP USER IF EXISTS`; a missing account is a success with
`revoked: false`. Both operations share one lock, idempotency state and audit
trail per container and account. Open sessions of a dropped account are not
terminated by the engine.

## `db.clearMariaSlowLog`

`db clear-mariadb-slow-log` accepts a root-owned request containing a validated
container name and root credential. Under a per-container lock it reads the
configured log path and enabled state, disables logging, invokes only the fixed
`truncate -s 0 <absolute-path>` argv inside the container, and restores the
previous enabled state. The path never enters a shell command. Requests have
idempotent transaction state and an append-only audit record.

## `db.configureMariaSlowLog`

`db configure-mariadb-slow-log` accepts a root-owned request containing a
validated container, root credential, enabled flag and optional finite
`longQueryTime` in the inclusive `0..=3600` range. When enabling, the threshold
is applied before the log is enabled; disabling ignores the optional threshold.
The fixed MariaDB argv runs under the same per-container lock namespace as
`db.clearMariaSlowLog`, with idempotent transaction state and audit records.

## `db.deleteValkeyKey`

`db delete-valkey-key` accepts a root-owned JSON request containing a validated
container name and one non-empty Valkey key of at most 4096 UTF-8 bytes. The
key is sent verbatim over stdin to the fixed `-x DEL` invocation and
never appears in process argv, transaction results or audit records. Lock and
transaction state are scoped by the key's SHA-256 digest. The result reports
whether the key existed and was deleted.

## `db.flushValkeyDb`

`db flush-valkey-db` accepts a root-owned JSON request containing a validated
container name and the exact confirmation token `FLUSHDB`. The engine rejects
missing, differently-cased or broader tokens before execution, then invokes
only the fixed `FLUSHDB ASYNC` command. Per-container locking,
idempotency, transaction state and audit records prevent overlapping or
ambiguous retries. The operation never exposes a generic Valkey command.

## `db.flushAllValkey`

`db flush-all-valkey` accepts a root-owned JSON request containing a validated
container name and the exact confirmation token `FLUSHALL`. `FLUSHDB` and all
other variants are rejected before execution. The engine invokes only the
fixed `FLUSHALL ASYNC` command and serializes the host-wide mutation
with its own per-container lock, idempotency state and audit trail.

## Valkey access control and the administrator wrapper

Valkey runs with its `default` user off (see the `images` repository). Every
Valkey operation runs `docker exec <container> sh /etc/valkey/wcp-valkey-cli.sh
<command>`: the wrapper reads the administrator's password from the container's
own environment, so no Valkey credential appears in a request, an argv or a
log. An older Valkey container without the wrapper makes these operations fail
(`SUBPROCESS_FAILED`) rather than fall back to an unauthenticated client.

## `db.provisionValkeySite`

`db provision-valkey-site` accepts a root-owned request with a validated
container, a site `domain` (lowercase letters, digits, hyphens and dots) and the
site's `database` (1 to 255; the image sets `databases 256`, database 0 stays
with the administrator), and requires an idempotency key. It needs Valkey 9.
The engine creates the ACL user `site_<domain>`, or replaces its password:
`ACL SETUSER ... reset on #<sha256> resetkeys ~* resetchannels db=<n>`, all
commands off, then the read/write/keyspace/data-type/transaction/connection
categories with `@dangerous` and `@admin` removed, and `FLUSHDB`,
`EVAL`/`EVALSHA` allowed back. `db=<n>` limits every command, `SELECT`
included, to the site's own database, so `FLUSHDB` there empties only the
site's data (Valkey checks every command and key inside a script against the
same user). No Pub/Sub channels. `ACL SAVE` persists the user. The password is
generated here (32 alphanumeric characters), reaches Valkey only as a SHA-256
hash and is returned once as a secret result together with `username` and
`database`. The transaction state keeps only the public part; a replay returns
it with `alreadyIssued: true` and no password.

## `db.revokeValkeySite`

`db revoke-valkey-site` empties the site's database (`DBSIZE`, then `FLUSHDB
ASYNC`), deletes the user (which also closes its connections) and runs `ACL
SAVE`. The database is read from the user's own ACL (`ACL GETUSER`), never from
the request. A site without a user is a success with `revoked: false` and
nothing flushed.

## `db.renameValkeySite`

`db rename-valkey-site` moves a site's Valkey user to a new domain name. The
request names the container, the new `domain` and the previous domain as
`from`. The engine reads the old user (`ACL GETUSER`: its single database and its
single SHA-256 password hash), creates `site_<new>` with the same database and
the same hash, deletes `site_<old>` (closing its connections) and runs `ACL
SAVE`. The password and the data stay as they were; only the user name changes.
A site whose old domain has no user is a success with `renamed: false`; a
different existing user under the new name is refused with `CONFLICT` and
nothing changes; a retry after a partial run (both users present and equal)
finishes the move.

## `db.flushValkeySite`

`db flush-valkey-site` empties the site's database and reports `keysRemoved`
and `database`; the user stays. The database comes from the user's ACL, so a
wrong request cannot empty another site's database, and a site without a user
is refused. The same flush is also available to the site itself (its user may
`FLUSHDB` its own database), without the panel.

## `backup.delete`

`backup delete` accepts a root-owned JSON request naming one `.sql` or
`.sql.gz` artifact beneath the fixed `/root/db-backups` root. The engine strips
that exact prefix, validates the remainder as a normal relative path and
deletes through an opened directory capability. It cannot delete a directory
or escape through traversal or symlink resolution. Missing files are an
idempotent success reported as `deleted: false`; transaction scope stores only
a SHA-256 digest of the relative path.

## `backup.createDatabase`

`backup create-database` accepts a root-owned JSON request containing a
validated database type/name, container, root password and retention window.
The fixed `mariadb-dump` or `pg_dump` argv streams stdout directly into an
exclusively-created temporary file beneath `/root/db-backups`; successful
completion atomically renames it to `<database>_<unix-seconds>.sql`, while a
failed or cancelled dump removes the temporary artifact. Retention deletes
only older `.sql` files carrying the same validated database prefix.

## `backup.scheduleDatabase`, `backup.unscheduleDatabase`, `backup.listScheduledDatabase`, `backup.runScheduledDatabase`

Scheduled database backups keep the database root password out of every
crontab line. `backup schedule-database` accepts a root-owned JSON request
(`dbType`, `database`, `container`, `rootPassword`, `schedule`,
`retentionDays`). The schedule is an allowlisted cron expression (five
`[0-9A-Za-z*/,-]` fields or `@hourly|@daily|@midnight|@weekly|@monthly|@yearly|
@annually`; `%`, `#`, newlines and `@reboot` are rejected). Under the same
`cron/root` lock `cron.installTab` uses, the engine writes
`<credentialRoot>/db-backup/<dbType>_<database>.json` (directory `0700`, file
`0600`, atomically), then installs the root crontab with one line:

```
<schedule> /usr/local/bin/ops-engine backup run-scheduled --db-type <t> --database <db> --retention-days <n> >/dev/null # [db-backup] <t>:<db>
```

The crontab is re-read just before the install and the request fails with
`CONFIG_HASH_MISMATCH` if it changed meanwhile; a rejected crontab restores the
previous credential file (or removes the new one). An existing line for the
same database and schedule, in either format, is replaced; other lines are
preserved byte for byte.

`backup unschedule-database` takes `dbType`, `database` and `schedule`, removes
the matching tagged lines (either format, enabled or disabled) and, after the
install succeeded, deletes the credential file when no engine-format line for
that database remains.

`backup list-scheduled` is read-only. It returns every `# [db-backup]`
line as `{line, schedule, dbType, database, retentionDays, enabled, format,
secretInCrontab}` where `format` is `engine` or `legacy`. For legacy lines
(the pre-engine `mariadb-dump -p'...'` / `PGPASSWORD='...'` form) the password
in `line` is replaced by `[redacted]` and `secretInCrontab` is true; they keep
running unchanged until they are removed or scheduled again.

`backup run-scheduled` is what cron runs. It refuses a credential file that is
group/other accessible, then goes through the same transactional path as
`backup.createDatabase` (per-database lock, `MYSQL_PWD`/`PGPASSWORD` only in the
process environment, atomic publish, retention). A failure is also printed to
stderr so cron can mail it.

## `backup.activateConfig`

`backup activate-config` consumes one root-owned bounded JSON plan containing
the three remote-backup configs, agent script and complete crontab. Four files
are staged beneath `/root/.wcp`, activated with exact modes and reverse-order
rollback, then `crontab -` is installed over stdin as the final commit step.
The operation uses a host-wide lock, idempotent transaction state and redacted
audit records; no submitted config or credential is persisted in engine state.
The backup config is free-form JSON; a PostgreSQL job for all databases (`*`)
may carry `lines`, a list of `{line, service, password}` (one per PostgreSQL
line of the stack). The bundled `backup-agent` then resolves each service's
container from the Compose labels when it runs and dumps every running line,
each database from its own line: a line whose container exists but is not
running, or does not answer, fails the job; a line that was never created is
recorded as `absent` in the snapshot manifest. The restore drill restores each
database into its own line's image.

## `backup.triggerNow`

`backup trigger-now` accepts only a request ID and optional idempotency key; it
has no caller-controlled command, path or payload. The engine invokes the fixed
`bash /root/.wcp/agents/backup-agent.sh` argv with a six-hour timeout under one
host-wide lock. Retries replay the recorded result instead of starting a second
backup, and completion or failure is recorded in the transaction and audit log.

## `wordpress.cleanup`

`wordpress cleanup` accepts a root-owned JSON request selecting one of four
fixed cleanup actions together with a validated runtime container, WordPress
root and site UID/GID. The root must be beneath a configured content root. The
engine invokes `docker exec` with a fixed argv and passes the developer-owned
PHP fragment as one argument to `wp eval`; no caller-controlled command text
is interpreted by a shell.

Two actions take a `keep` number (1 to 100), and only they accept it: `revisionsKeep` deletes all
but the newest `keep` revisions of every post (through `wp_delete_post_revision`, so revision
metadata goes with them), and `preview` reads and changes nothing: it prints one JSON object with
`keep`, `revisions` (all), `revisionsOver` (how many `revisionsKeep` with this `keep` would delete),
`transients` and `transientBytes` (non-timeout transient options, site transients included) and
`expiredTransients`. `features.wordpressCleanupKeep` tells a client the engine knows both.
`revisionsKeep` first dumps the database (`wp db export`) to a new 0600 file
`/root/db-backups/wordpress-cleanup/<nanoseconds>-<pid>.sql` and appends
`Database backup: <path>` to its output; if the dump fails nothing is deleted
and the operation fails with `SUBPROCESS_FAILED`. `features.wordpressCleanupSnapshot`
tells a client the engine does this.

## `wordpress.install`

`wordpress install` accepts a root-owned JSON request containing the
validated runtime container, WordPress root, site UID/GID, domain, site
title, admin credentials and already-provisioned database/cache connection
details. The WordPress root must already exist beneath a configured content
root (the control plane's own site-creation step creates and owns it) and
must not escape that root through a symlink; this operation never creates
or removes that directory itself. Under a per-site lock, it runs a fixed
WP-CLI sequence as the site's own UID/GID: `wp core download` (with a fixed
`bg_BG`, falling back to `en_US`, locale), `wp config create` and `wp core
install` are the critical path — any failure fails the whole request, with
no partial WP-CLI argument accepted from the caller. Object-cache wiring,
the bundled cache plugin and disabling native WP-Cron run afterward as
best-effort steps whose own output is not checked, matching the raw-shell
behavior this operation replaces. The operation is idempotent and
transaction/audit recorded like every other WordPress mutation here.

## `wordpress.clone`

`wordpress clone` accepts a root-owned JSON request naming the source and
staging WordPress roots (each validated beneath a configured content root,
neither nested inside the other), their runtime containers/UID-GID pairs,
the MariaDB container, the already-provisioned staging database name and
the MariaDB root password. Under one lock scoped to the staging root, the
engine (re)creates the staging directory fresh - any prior contents are
removed first, mirroring the `rsync --delete` this replaces - and populates
it with a fixed, bounded `cp -a` subprocess; exports the source database
with `wp db export -` into a request-scoped file beneath the fixed backup
root; imports it into the staging database with the same bounded restore
client `db.restore` uses, deleting the dump immediately afterward either
way; and finally re-chowns the copied tree to the staging site's own
UID/GID with `permissions.fixOwnership`'s own fd-relative repair walk. Any
failure removes the staging directory this request itself (re)created. The
operation is idempotent and transaction/audit recorded.

An optional `stagingDefaults` list makes the copy safe, from a closed set
(anything else is rejected): `noindex` (`blog_public` = 0), `disableCron`
(`DISABLE_WP_CRON`), `blockMail` (a must-use plugin short-circuits `wp_mail`)
and `blockPayments` (the same plugin hides every WooCommerce payment gateway).
They apply to the copy only, after the domain replacement. The plugin is
written to `wp-content/mu-plugins/wcp-staging-safety.php` (refused through a
symlinked `wp-content`/`mu-plugins`) and the clone verifies that it loads; if
it does not, the clone fails and is rolled back rather than reporting a copy
that can still mail or charge customers. `capabilities` reports
`features.cloneStagingDefaults`; an engine without it rejects the key.

## `joomla.clone`

`joomla clone` accepts a root-owned JSON request naming the source and staging
Joomla roots (each beneath a configured content root, neither nested inside
the other), the staging runtime container and UID/GID, the MariaDB container,
the already-provisioned staging database, its user and password, and the
MariaDB root password. The source must be a Joomla 4 or later site (it needs
`cli/joomla.php`) whose `configuration.php` uses `mysqli`/`pdomysql` against
that same MariaDB container; anything else is refused before the staging site
is touched.

Under a lock scoped to the staging root the engine snapshots the staging
database and any existing staging files, (re)creates the staging directory
with a bounded `cp -a`, and rewrites only the copy's `configuration.php`: `db`,
`user`, `password`, `host`, a freshly generated 32-character `secret`, and
`log_path`/`tmp_path`/`cache_path` when they point into the source root; a
non-empty `live_site` is emptied. Each of those lines must exist exactly once
in the plain `public $name = value;` shape Joomla writes, otherwise the
operation fails closed. A symlinked `configuration.php` is refused, the file is
replaced with a temporary file and a rename, and nothing is evaluated. The
source database is dumped with `mariadb-dump` (read only, `--single-transaction`)
and imported into the staging database with the `db.restore` client, the copy
is re-chowned to the staging site's UID/GID, and finally Joomla's own console
(`php cli/joomla.php extension:list`) is run as the site user: it must boot
with the new credentials and read the copied tables. Any failure restores the
staging database and files; an interrupted run leaves `pending.json` that
`site.reconcile` rolls back, like `wordpress.clone`. Idempotent and
transaction/audit recorded; the source site is never written.

An optional `stagingDefaults` list, from a closed set (anything else is
rejected): `noindex` (`robots` = `noindex, nofollow`) and `blockMail`
(`mailonline` = false). The copy's database content is not search-replaced:
Joomla keeps few absolute URLs and a blind replace could damage serialized
data.

## `drupal.clone`

`drupal clone` accepts a root-owned JSON request naming the source and staging
project roots (each beneath a configured content root, neither nested inside the
other), an optional `documentRoot` (a plain relative path, empty for the classic
layout, `web` for a Composer project), the source and staging runtime containers
with their UID/GID, the MariaDB container, the already-provisioned staging
database, its user and password, the MariaDB root password, an optional
`stagingDomain` (a lower-case DNS name) and `recoveryEvidence`. The source must be
a single-site Drupal (`sites/default/settings.php`, a regular file with no
symlinked component) whose own Drush (`drush status`, no password in its output)
reports a `mysql` database on that same MariaDB container, different from the
staging database; anything else is refused before the staging site is touched.

Under locks on both roots the engine dumps the staging database and moves any
existing staging files aside, copies the source with a bounded `cp -a`, and
appends exactly one generated override block to the copy's `settings.php`:
database name/user/password/host, a freshly generated 64-character `hash_salt`
(a copy never shares the source's one-time-link and session trust), the optional
`trusted_host_patterns` for `stagingDomain`, and, with `blockMail`, the
`test_mail_collector` mail interface. `settings.php` is arbitrary PHP: the
engine parses and evaluates nothing, refuses a file that closes PHP with `?>` or
names the source directory, writes through a temporary file and a rename
keeping the mode, and never writes the source. The source database is dumped
read-only (`--single-transaction`) and imported with the `db.restore` client,
the copy is re-chowned to the staging UID/GID, and Drush run against the copy
must report the copy's own database as connected and bootstrapped. Only then
does `sanitize` run `drush sql:sanitize --yes` (user emails and passwords), and
the copy is checked again, so a rewrite that did not take effect can never
sanitise the source. Failure restores the staging database and files; an
interrupted run leaves `pending.json` that `site.reconcile` rolls back, like
`wordpress.clone` and `joomla.clone`. A file or config directory the source
keeps outside its project root (an absolute private path) is shared with the
copy. Idempotent and transaction/audit recorded.

`stagingDefaults` is a closed list (anything else is rejected): `sanitize` and
`blockMail`. `recoveryEvidence` behaves as for `wordpress.clone` (pinned
database container, retained checkpoint instead of speculative rollback).

## `wordpress.updateCore`

`wordpress update-core` accepts a root-owned typed request containing the
validated runtime container, WordPress root, site UID/GID and an optional
bounded version. Under a per-site lock, the engine first streams a complete
site archive and `wp db export -` into a request-specific recovery directory
beneath `/root/db-backups/wordpress-updates`. Only after both recovery
artifacts complete does it invoke the fixed `wp core update` argv as the site
UID/GID. The operation is idempotent and transaction/audit recorded; no shell
command or free-form WP-CLI argument is accepted.

## `wordpress.updatePlugins`

`wordpress update-plugins` reuses the recovery-first, per-site transaction
boundary of `wordpress.updateCore`. It accepts either an empty plugin list,
which maps only to the fixed `--all` flag, or at most 128 validated plugin
slugs. A full site archive and database export must complete before the fixed
site-UID `wp plugin update` argv runs. Plugin names never enter a shell.

## `wordpress.updateThemes`

`wordpress update-themes` uses the same recovery-first per-site transaction.
It accepts an empty theme list only as the fixed `--all` mode, or at most 128
bounded theme slugs. The full site archive and database export must complete
before the fixed site-UID `wp theme update` argv runs; no theme name is
interpreted by a shell.

## `wordpress.rotateCredentials`

`wordpress rotate-credentials` accepts a root-owned JSON request containing
the validated runtime container, WordPress root, site UID/GID, the MariaDB
container, the MariaDB root password and a caller-generated new password.
Under a per-site lock, the engine reads the site's current `DB_USER` and
`DB_PASSWORD` out of `wp-config.php`, applies the new password to the
MariaDB account with `ALTER USER ... IDENTIFIED BY` (fed to `mariadb` over
stdin, like `db.provisionMariaDb`) and writes it to `wp-config.php` with `wp
config set`, then verifies database connectivity with `wp db check`. If
writing the new password or the connectivity check fails, both MariaDB and
`wp-config.php` are reverted to the prior password before the request
fails. The MariaDB root password and both the old and new site passwords
never appear in a subprocess argument list. The operation is idempotent and
transaction/audit recorded like every other WordPress mutation here.

## `wordpress.dropTables`

`wordpress drop-tables` accepts a root-owned JSON request containing the
validated runtime container, WordPress root, site UID/GID and an explicit list
of 1..=200 unique table names (`[A-Za-z0-9_$]`, at most 64 bytes each). Under a
per-site lock the engine re-reads, as the site user, the `table_prefix`
(`wp config get`), every table carrying that prefix
(`wp db tables --all-tables-with-prefix`) and the set WordPress registers
(`wp db tables --scope=all`, plus `--network` on a multisite). A table is
dropped with a fixed ``DROP TABLE IF EXISTS `name` `` only when it carries the
prefix, still exists and is not registered; core and registered tables are
always refused. The result lists every requested table as `dropped` or
`refused` with a reason (`wrongPrefix`, `notFound`, `registered`,
`dropFailed`). If the registered listing does not contain the core
`{prefix}options` table the request fails before anything is dropped. The
operation is transaction/audit recorded and replays its outcome for a retried
request with the same idempotency key, like every other WordPress mutation.
It takes no backup: callers are expected to have shown the user the exact
names (and typically to have taken a database export) before sending them.

## `tool.install`, `tool.remove`, `tool.status`

Host-managed tools are mounted read-only into the runtime containers instead of
being baked into their images. The catalog is compiled into the engine: one
pinned official release URL, exact version and SHA-256 per tool (`wp-cli`, from the official `wp-cli/wp-cli` GitHub release, pin
cross-checked against the published `.sha256` and `.sha512`; and `composer`,
`composer.phar` from getcomposer.org, pin cross-checked against the published
`composer.phar.sha256sum`).
Requests name only a catalog tool; there is no way to supply a URL, version
or path.

`tool install --tool wp-cli --request-id <uuid> [--idempotency-key <key>]`
downloads the pinned release over HTTPS with a size and time bound, verifies
the SHA-256 and that the file has the expected shape (for WP-CLI, a PHP phar),
and installs it root-owned and executable as
`/var/lib/wcp/tools/wp-cli/<version>/wp.phar`. A relative `current` symlink is
switched to the new version with a same-directory atomic rename, so a
container reading `/var/lib/wcp/tools/wp-cli/current/wp.phar` sees either the
old or the new file. Other version directories are pruned. An intact install
of the pinned version is left alone (`changed: false`) without downloading; a
damaged one is repaired. Download failures are reported as
`artifact_fetch_failed` / `timeout`, digest or shape mismatches as
`artifact_verification_failed`, and nothing is installed in either case.

Every action that runs WP-CLI in a site's container (all `wordpress.*`
operations except `wordpress.migrateDiscard`, and `site.adminUsers` /
`site.adminLogin` for a WordPress site) first checks that the managed WP-CLI is
installed on the host. If it is not, the request fails with
`DEPENDENCY_UNAVAILABLE` ("WP-CLI is not installed on this server; install the
managed tool first") before anything is staged or run, because WP-CLI is not
part of the runtime images.

`tool remove --tool wp-cli` removes `current` first and then the tool
directory; removing an absent tool is `changed: false`.

`tool status` returns, for every catalog tool, the pinned version, the
installed version `current` points at, whether the tool is recorded as
selected on this host, and whether the installed file still hashes to its
pinned digest (`intact`).

Install and remove run under one per-host lock, are transaction/audit
recorded, and replay their outcome for a retried request with the same
idempotency key. The selection is recorded in the engine state root
(`tools/selection.json`).

## `drupal.watchdog`

`drupal watchdog --request-file F` is read-only: no lock, transaction or audit
record. The root-owned request carries `container`, `projectRoot`,
`documentRoot`, `uid`, `gid` and optionally `count` (1-200, default 50),
`severity` (`emergency`, `alert`, `critical`, `error`, `warning`, `notice`,
`info`, `debug`; exactly that level) or `severityMin` (the same names; that
level and every more severe one, `--severity-min`; not both) and `type` (a Drupal log channel: 1-64 characters of letters,
digits, space, `.`, `_`, `-`). Unknown fields are rejected. The engine runs
`drush watchdog:show --format=json --count=N [--severity=Level] [--type=..]` (Drush matches the capitalised level label and an existing log channel; an unknown `type` makes Drush fail, so the request fails with `SUBPROCESS_FAILED`) as
the site user and returns `{"entries": [{id, date, type, severity, message,
truncated?}]}`, newest first. Messages are redacted before they leave the
engine: URLs lose credentials, query string and fragment (`?[redacted]`),
`password=`/`token:`/`Bearer ...` values, e-mail addresses, long opaque
strings and PEM blocks are replaced, markup and control characters removed,
and a message is cut at 500 characters (`truncated: true`). Hostname, user name,
referer and location are never returned. Without Drush the error is
`DEPENDENCY_UNAVAILABLE`; a site without the Database Logging module fails
with `SUBPROCESS_FAILED`. Advertised in `capabilities.operations` as
`drupal.watchdog`.

In a multisite project the request adds `site: {"host", "directory"}`
(advertised as `features.drupalWatchdogSite`). The engine reads
`<documentRoot>/sites/sites.php` as text (never executed, no symlink followed):
only plain `$sites['host'] = 'directory';` lines are accepted, `directory` must
be the one mapped to `host` (no fallback to `default`), and `sites/<directory>`
must be a real directory. It then runs Drush with `--uri=<host>` and requires
`drush status` to report `sites/<directory>` with `Connected` and the same
database name as `drush sql:conf`. Otherwise the request fails with
`INVALID_INPUT` and a message ending `nothing was read`. The answer then adds
`site: {host, directory, database, tablePrefix?}`; no credential is returned.
Without `site` the request and the answer are unchanged.

## `drupal.cacheRebuild`, `drupal.cronRun`, `drupal.maintenance`

`drupal cache-rebuild`, `drupal cron-run` and `drupal maintenance` each accept
a root-owned JSON request with the validated runtime container, the Drupal
project root, the public document root (the project root itself or a directory
below it), the site UID/GID and, for `maintenance` only, an explicit
`"state": "on"` or `"off"`. Unknown fields are rejected, so there is no way to
name a Drush command or argument: the operation selects a fixed argv
(`cache:rebuild`, `core:cron`, or `state:set system.maintenance_mode 1|0
--input-format=integer` followed by `cache:rebuild`).

Under a per-site lock the engine runs Drush inside the site's container as the
site user, never root, from the project root: the project's own
`vendor/bin/drush` when it is executable, `drush` on `PATH` otherwise, with
`--root=<document root>`. `maintenance` reads `system.maintenance_mode` back
and fails the request if Drupal does not report the requested state. Output is
bounded and the response carries no Drush output, only the action, the
maintenance mode read back (for `maintenance`) and the completion time. The
operations are transaction/audit recorded and replay their outcome for a
retried request with the same idempotency key.

`cache-rebuild` also accepts `site: {"host", "directory"}` for one site of
a multisite project (advertised as `features.drupalCacheRebuildSite`). The
site is confirmed like `drupal.watchdog` does (static `sites.php` of plain
`$sites['host'] = 'dir';` lines, `directory` is the one mapped to `host`, Drush
run with `--uri=<host>` selects `sites/<directory>` with a connected database)
before anything runs, under the project lock and then the lock of
`sites/<directory>`; otherwise the request fails with `INVALID_INPUT` and a
message ending `nothing was changed`. `cron-run` and `maintenance` take `site` the same way
(advertised as `features.drupalCronMaintenanceSite`). Every other Drupal action refuses `site`.

## `drupal.automatedCron`

`drupal automated-cron` takes the same request as the other Drupal actions plus
an optional `"interval"` (whole seconds, 0 to 31536000, default `0`; refused for
every other Drupal action). It switches Drupal's web-triggered cron
(`automated_cron.settings:interval`, `0` = off) so a system cron job can own the
schedule, and can restore a previous interval. Under the same lock, idempotency
and audit rules it runs, as the site user in the site's container, `drush
config:get automated_cron.settings interval --format=json`, then (only when the
value differs) `drush config:set --input-format=yaml automated_cron.settings
interval <n>`, then reads it back and fails with `subprocessFailed` if Drupal
does not report the requested value. Nothing is written to files. When Drush or
Drupal cannot report the interval (no Drush, no Drupal, the `automated_cron`
module uninstalled) the request fails before anything is set. The result has
`previousInterval`, `interval` and `changed` (`false` for a repeat). The read
accepts a nonnegative integer or a single JSON entry named
`automated_cron.settings:interval`, as emitted by Drush; unrelated keys, extra
entries, strings and malformed output are refused.

## `drupal.updateDb`

`drupal update-db` takes the same request as the other Drupal actions
(without `state`). Under the per-site lock the engine first runs `drush
updatedb:status --format=json` as the site user. When no update is pending it
stops there (`changed: false`, `updatesPending: 0`): nothing is mutated. When
updates are pending the engine, in this order: reads the maintenance mode
(`state:get system.maintenance_mode`; unreadable output fails the request
before anything changes), dumps the database into the
backup root (for MySQL/MariaDB: connection from `drush sql:conf` and the
database container's own `mariadb-dump`, so the PHP container needs no client,
the password only in the environment of that one `docker exec`; the
connection host must be the database container's name; other drivers use
`drush sql:dump`) at `drupal-updates/<requestId>/database.sql` (a failed dump is
deleted and the request fails with no update run), turns maintenance mode on
unless it already was, runs `drush updatedb --no-interaction` (30 minute
limit) and reads `updatedb:status` again; the request fails with
`SUBPROCESS_FAILED` if any update is still listed. Whatever happened, the
engine then puts the PREVIOUS maintenance mode back (also after an error, a
timeout or a cancel); if it cannot, the request fails with a message saying
the site may still be in maintenance mode. Status output that is not a JSON
list or object is refused rather than guessed at. The result carries
`changed`, `updatesPending` (before), `updatesRemaining` (after, `0` on
success), `previousMaintenanceMode` and `backupFile` (relative to the backup
root) and no Drush output. `capabilities` advertises
`features.drupalUpdateDbSafety`; an engine without it neither backs up nor
toggles maintenance, so clients must keep their own warning.

## `joomla.updateCore`, `joomla.restoreUpdate`

`joomla update-core` and `joomla restore-update` accept a root-owned JSON
request with `container`, `projectRoot`, `uid` and `gid` (and, for restore,
`recoveryId`) and, for `update-core` only, `allowMajor` (boolean, default false;
advertised as `features.joomlaUpdateMajor`), one lock/idempotency/transaction/audit-backed request on a
single-site Joomla 5 or later project (a Joomla 4 or older site is refused as
invalid input before anything runs: its console has no `core:update:check`). Nothing else is accepted; there is no
command argument.

Preflight changes nothing: the project must have `cli/joomla.php` and a
regular `configuration.php` whose database is `mysqli`/`pdomysql` on a
container name, the installed version is read from
`administrator/manifests/files/joomla.xml`, and `core:update:check` must offer
a version with the **same major number**, or with the **next** major number
when the request sets `allowMajor` (the caller's explicit confirmation; any
other jump is refused). A site that is current, an unconfirmed major
jump, an update server that cannot be reached and an answer the engine does
not recognise are refused before anything is written.

Then the engine writes a recovery bundle under
`joomla-updates/<requestId>/` in the backup root (`files.tar.gz`, a
`mariadb-dump` of the site database, `manifest.json` with SHA-256 sums, and
`steps.json`, a journal of step names), puts the site offline (`site:down`),
runs Joomla's own `php cli/joomla.php core:update` as the site user (the
console fetches, verifies and unpacks the package and finalises the database;
the engine downloads nothing), probes the site (installed version equals the
offered one and `extension:list` boots and reads the database) and puts the
site back to its earlier mode. Any failure after the bundle is rolled back by
the engine itself: the project root is emptied and extracted from the bundle,
the database is emptied and re-imported, and the probe runs again. The result
is `updated` (`versionBefore`, `versionAfter`), `rolledBack` (with a fixed
`reason`, never tool output) or, when the rollback itself fails, a
`recovery required` error naming the `recoveryId`; a rollback that cannot be
proved is never reported as success. `joomla.restoreUpdate` runs the same
rollback from a kept bundle (bundles are pruned after seven days).

A later `joomla.*` update request for the same project first rolls back an
earlier update whose journal did not end in `finished` or `rolledBack`, and
reports interrupted requests of these operations in `operation.incomplete`
with `recoveredBy: joomla.restoreUpdate`. Extensions are not updated: Joomla's
console has no command for it.

An interrupted `drupal.updateCore`, `drupal.updatePackages` or `joomla.updateCore`
row with a complete bundle also carries `restore: {projectRoot, site?: {host,
directory}}` from the bundle manifest; the bundle id is the row's `requestId`.
Absent means unknown.

## `nextcloud.updateCore`, `nextcloud.restoreUpdate`

`nextcloud update-core` and `nextcloud restore-update` accept a root-owned JSON
request with `container`, `projectRoot`, `documentRoot` (the Nextcloud code
directory: one directory directly below the project, as `application.install`
makes it), `uid` and `gid`, and, for `update-core`, `archive: {url, sha256}`
(the pinned release: only
`https://download.nextcloud.com/server/releases/nextcloud-X.Y.Z.tar.bz2` and
a lowercase SHA-256) or, for restore, `recoveryId`. One
lock/idempotency/transaction/audit-backed request; nothing else is accepted
and there is no command argument.

Preflight changes nothing and downloads nothing until it holds: `occ`,
`version.php` and `config/config.php` are regular files, `config.php` names a
MySQL/MariaDB (`dbtype` `mysql`, `dbhost` a container name, with an optional
`:port`; PostgreSQL, SQLite, a socket, `localhost` and an address are
refused), the data directory (`datadirectory`) is named and lies outside the
code directory, `occ status --output=json` reports an installed site whose
version equals the one in `version.php`, a boolean maintenance mode and no
pending upgrade (anything unclear is refused, never assumed), and the pinned
version is **newer** than the installed one and the **same or the next major**
(the same version, an older one and a skipped major are refused).

Then the archive is fetched with `pinned_download` (no redirect, size and time
limits, SHA-256 must equal the pin), unpacked beside the site as
`<project>/.wcp-nc-update-<requestId>/public` (no absolute names, links out of
the tree, hardlinks or devices), its `version.php` must be the version the URL
names, and the tree passes to the site's UID. The engine then writes a recovery
bundle under `nextcloud-updates/<requestId>/` in the backup root
(`files.tar.gz` of the code directory with `config/`, a `mariadb-dump`,
`manifest.json` with SHA-256 sums and `steps.json`, a journal of step names).
The data directory is neither copied nor touched. The database is dumped just
before maintenance mode goes on, so a change made to it in that short window
is not in the bundle.

The update itself: `occ maintenance:mode --on` (skipped when the site was
already in maintenance), the code directory's content is replaced by the
release's (the site's `config/`, `custom_apps/`, `themes/` and `.user.ini`
stay), `occ upgrade --no-interaction` as the site user, `occ maintenance:mode
--off` (only if it was off before) and a probe: `occ status` reports the new
version, the earlier maintenance mode and no pending upgrade. Any failure
after the bundle is rolled back by the engine itself: the code directory is
emptied and extracted from the bundle (which also brings the earlier
maintenance mode back), the database is emptied and re-imported, and the probe
runs for the old version. The result is `updated` (`versionBefore`,
`versionAfter`), `rolledBack` (with a fixed `reason`, never tool output) or,
when the rollback cannot be proved, a `recovery required` error naming the
`recoveryId`. `nextcloud.restoreUpdate` runs the same rollback from a kept
bundle (bundles are pruned after seven days). The database password is read
from `config.php` only to be put in the environment of one `docker exec` (dump
and restore); it is in no argument, journal, audit record or result.

A later `nextcloud.*` update request for the same project first rolls back an
earlier update whose journal did not end in `finished` or `rolledBack` (and
removes unpacked releases a dead request left), and reports interrupted
requests of these operations in `operation.incomplete` with
`recoveredBy: nextcloud.restoreUpdate`. Apps are not updated separately:
`occ upgrade` handles the ones Nextcloud ships and disables incompatible
third-party apps itself.

## `drupal.updateCore`, `drupal.updatePackages`, `drupal.restoreUpdate`

`drupal update-core`, `drupal update-packages` and `drupal restore-update` take
a root-owned JSON request `{container, projectRoot, documentRoot, uid, gid}`
plus `packages` (`updatePackages`: 1 to 128 `vendor/name` identifiers of
lowercase letters, digits, `.`, `_`, `-`; each must already be in
`composer.lock`; `drupal/core*` is refused) or `recoveryId` (`restoreUpdate`: the
request id of the update to undo). Unknown fields, versions and commands are
rejected. Everything runs under the per-site lock shared with the other Drupal
actions.

Preflight changes nothing and refuses with `INVALID_INPUT` a multisite project
(more than one `sites/*/settings.php`, or a `sites/sites.php` map), a project
without `composer.json` and `composer.lock`, a database that is not MySQL/MariaDB
reachable by container name, and (`updateCore`) a `composer.json` that requires
no `drupal/core*` package. Then, in order: the maintenance mode is read; the
recovery bundle is written to the backup root at
`drupal-updates/<requestId>/` (`files.tar.gz` of the project root,
`database.sql`, `manifest.json` with versions, the previous maintenance mode and
SHA-256 sums; a failure here ends the request with nothing changed); maintenance
mode goes on unless it already was; `composer update <names> --with-dependencies`
runs as the site user with the managed Composer (`updateCore` names the
`drupal/core*` packages composer.json requires); `drush updatedb` and `drush
cache:rebuild` run; the health probe requires `drush status` to report
`bootstrap: Successful`, no pending database update, and, for core, the
version `composer.lock` now holds.

When any step after the bundle fails, the engine rolls back by itself: the
bundle's checksums and archive are verified, the project root is emptied and the
archive extracted, the database is dropped and re-imported, the cache rebuilt
and the probe run against the previous core version. The result then has
`outcome: "rolledBack"` and a `reason`. If the rollback itself or its probe
fails, the request fails with `SUBPROCESS_FAILED` and a message starting with
`recovery required`; the bundle is kept. `restoreUpdate` runs the same rollback
on request and reports `outcome: "restored"`; it refuses a missing bundle
(`NOT_FOUND`) or one whose files do not match the manifest (`INVALID_INPUT`)
before removing anything. A successful update reports `outcome: "updated"` and
`versionsBefore`/`versionsAfter` for the requested packages and core. Results
carry no Composer or Drush output. `composer update` is blocked by Composer itself when the
locked core is affected by security advisories; such a request fails and is rolled back with
nothing changed.

In a multisite project the request adds `site: {"host", "directory"}` (advertised
as `features.drupalUpdateSite`); without it a multisite project is refused. The
site is confirmed like `drupal.watchdog` does (static `sites.php`, `directory`
is the one mapped to `host`, Drush run with `--uri=<host>` selects
`sites/<directory>` with a connected database), and the site's tables must have
no prefix, because the rollback empties the whole database; otherwise the
request fails with `INVALID_INPUT` and a message ending `nothing was changed`.
Composer and core are shared code, so every site changes: the result adds
`site: {host, directory, database, affectsAllSites: true, recoveryScope}`. The
bundle holds the whole project's files and the named site's database only;
other sites' databases are neither saved nor restored. The manifest records the
site, and `restoreUpdate` (and the automatic rollback of an interrupted update)
uses that site's `--uri`; a restore that names another site, or none, is refused.

## `system.updatesStatus`

Read-only. Reports the host's pending apt upgrades (a simulated `apt-get -s dist-upgrade` over the package lists already on disk, so nothing is installed and no lock is taken), whether `/var/run/reboot-required` exists, the time of the last successful `apt-get update` and the `End-Date` of the newest apt run that upgraded packages (server-local, as apt logged it). Each package carries its name, installed and candidate version and whether the candidate is in a `-security` pocket; at most 500 are listed and `truncated` says when more are pending.

`attempts` counts the runs of `unattended-upgrades` in the current log file over the last 30 days (`runs`, and `failed` for the runs that logged an `ERROR`, with `since` the first day covered; rotated logs are not read). `history` lists the newest 10 runs of that log, newest first (`startedLocal` server-local, `result` one of `installed`, `nothingToDo`, `failed`, `unknown` when no end line was recognised, `packages` the names announced by `Packages that will be upgraded:` up to 30 and `packageCount`); only start, package and result lines are read, never configuration lines. `kernel` compares the running kernel (`/proc/sys/kernel/osrelease`) with the newest `/boot/vmlinuz-*` of the same flavour (`behind`). `securityUpdates.enabled` says whether `Unattended-Upgrade::Allowed-Origins` (as `apt-config` resolves it) contains a `-security` pocket.

A fact that cannot be read is reported as `unknown` (`pending.state`, `reboot.state`, `attempts.state`, `history.state`, `kernel.state`, `securityUpdates.state`) or `null` (the two times), never as "nothing pending" or "no reboot needed". A failed or oversized `apt-get` run makes `pending` unknown. It does not run `apt-get update`; the lists may be stale, and `listsUpdatedAt` says how stale. Linux hosts only.

## `system.updatesCheck`

Refreshes the apt package lists with `apt-get update` (nothing is upgraded or installed) under the usual lock, idempotency key, transaction and audit record, so `system.updatesStatus` can report current lists. A failed refresh is `SUBPROCESS_FAILED` (`TIMEOUT` after 10 minutes) and leaves the previous lists as they were; a replay of a finished request returns the recorded result without running apt again. Takes only `--request-id` and an optional `--idempotency-key`. Linux hosts only.

## `system.updatesApply`

Installs the pending apt upgrades of the packages named in a root-owned request file `{"packages": [...]}` (1 to 100 names, no duplicates, plain Debian names without an architecture suffix or pattern characters; unknown keys are refused) with `apt-get install --only-upgrade`, under the usual lock, idempotency key, transaction and audit record. There is no "upgrade everything".

Before installing anything, and under the lock, the engine refuses with `INVALID_INPUT` a package that is not a pending upgrade of an installed package (so this cannot install an arbitrary package), a Docker package (`docker-ce`, `docker-ce-cli`, `docker.io`, `containerd`, `containerd.io`, `runc`, the Compose and Buildx plugins and the rest of what `system.installDocker` owns or replaces; those are updated through the managed services), and any request whose simulation (`apt-get -s install --only-upgrade`) would remove a package, change a Docker package, or install a package that `system.updatesStatus` does not list as pending. Pending upgrades that cannot be read make the request fail (`SUBPROCESS_FAILED`) rather than be guessed.

The install runs with `DEBIAN_FRONTEND=noninteractive`, `NEEDRESTART_MODE=l` (needrestart only lists; it restarts nothing) and `--force-confold`, for at most 30 minutes (`TIMEOUT`). A held apt or dpkg lock is `CONFLICT`. The host is never rebooted and the `unattended-upgrades` configuration is not touched.

The result lists, per package, the installed version before and after (`dpkg-query`) and `upgraded`, `unchanged` or `unknown` (a version that could not be read is never reported as unchanged), `completion` (`complete`, or `partial` when `apt-get` failed after some packages had changed; a failure that changed nothing is `SUBPROCESS_FAILED`) and `reboot` (`required`, `notRequired` or `unknown`, as in `system.updatesStatus`). A replay of a finished request returns the recorded result, and of a failed one the recorded failure, without running apt again. Linux hosts only.

## `runtime.patchUpdate`

`runtime patch-update --request-file <file> --request-id <id> [--idempotency-key <k>]` moves one container of the managed stack to a newer image of the same release line, by hand. Restarting a shared PHP or database container interrupts every site on it, so there is no automatic path. The root-owned request file is `{"service","image","resolvedVersion","sites":[...],"confirm":"RESTART <service>"}`; unknown keys are refused. `confirm` must be exactly `RESTART <service>`, and `sites` is the list of host names the caller told the user would be interrupted; the engine cannot enumerate them, so it records the list in the result and the audit trail.

The engine decides what a patch is. It refuses, without changing anything, unless `image` is a digest-pinned `ghcr.io/orbden/...` reference of the repository the service already runs, `runtime.patchStatus` judges it `patchPending` from the running image's version and `resolvedVersion` (another line, an older image or an unreadable version is `INVALID_INPUT`), and the compose file's image for the service is a `${VAR:-default}` whose variable `.env` does not set. An image the service already runs is a no-op (`changed: false`).

Under the shared stack lock and the request's transaction it stages the compose file with only that service's default image replaced, validates it, applies the image policy to every service and pulls that service, writes a journal, backs the live file up as `docker-compose.yml.rollback-<request id>` and moves the staged file in. `docker compose up -d --no-deps <service>` then recreates only that service, which must be running and healthy within the health bound (ingress must also publish `443/tcp`). If it is not, the file is restored and the service is brought up on the previous image again (`CONFIG_RELOAD_FAILED`, previous image restored), or `CONFIG_RECOVERY_FAILED` when that fails too. A journal left by a dead process is rolled back by the next run first. A replay of a finished request returns the recorded result or failure. The result and the journal hold image references, versions and site names only. Linux hosts only.

## `runtime.setPatchWindow`, `runtime.runPatchWindow` and `runtime.patchWindowStatus`

The service patch window moves the managed containers to images the owner
approved, once a day at a server-local time, without anyone present. It is off
until switched on and never restarts anything it was not told to.

`runtime set-patch-window --request-file <root-owned file> --request-id <uuid>`
takes `{"enabled", "hour", "minute", "targets", "confirm"}`. Switching it on
needs `confirm` to be exactly `AUTOMATIC RESTARTS` (restarting a shared PHP or
database container interrupts every site on it) and one to twenty `targets`,
each `{"service", "image", "resolvedVersion", "sites"}` checked like a
`runtime.patchUpdate` request (a digest-pinned `ghcr.io/orbden/...` image, a
dotted version, host names), one per service. The engine stores them in the
root-only file `/etc/wcp/service-patch-window.json` and installs the fixed
`wcp-service-patch` systemd timer (`OnCalendar=*-*-* HH:MM:00`,
`Persistent=false`, so a missed run is not made up at a random time). Switching
it off removes the timer and the approval; a new switch-on clears every block.
The result is `{enabled, hour, minute, targets, timer}`; `timer` is
`installed`, `removed` or `unavailable` (systemd is not the running init: the
window is stored but does not run by itself).

`runtime run-patch-window --request-id <uuid>` is what the timer starts. Each
approved, unblocked target goes through the `runtime.patchUpdate` sequence one
service at a time (the engine judges from the running image that it is a
patch, waits for health, restores the previous image on failure). A target
that is not a patch (already current, another line) or a stack that is busy
is `skipped`; a failure is `failed`, restores the previous image and blocks
that image: the next day does not retry it, and a new confirmation clears the
block. The result, also kept in the file, is `{atUnixSecs, results:[{service,
outcome, message?}]}` with `outcome` one of `updated`, `alreadyCurrent`,
`skipped`, `failed`. Nothing new enters the window by itself: a newer image
needs a new approval.

A run with a `failed` target is also told to the webhook channels the agents
use, from the engine itself, so it reaches the owner with the panel closed: it
reads `/root/.wcp/notify.conf` (written by the panel), skips channels that are
disabled, have `on_failure` false or are not `https://`, and posts the same
bodies as the agents (Slack `text`, Discord `content`, otherwise
`{"event":"service-patch-window","status":"failed",...}`) with names and the
engine's short reasons only. The address and body go to `curl` on stdin, never
in an argument. Delivery is best effort: a missing file or a failed post
changes nothing about the run.

`runtime patch-window-status` is read-only: `{configured, window, timerInstalled}`
with the stored settings, targets, blocked images and the last run.

## `runtime.patchStatus`

`runtime patch-status --request-file <file>` reports, for every container of the managed stack (compose project `wcp`), the full version it runs and how a caller-named candidate image compares. It is local and read-only: it asks the local Docker daemon and fetches nothing. The root-owned request file is `{"candidates":[{"service","digest","resolvedVersion"}]}` (at most 64, unique `service`, `digest` as `sha256:<64 hex>`, `resolvedVersion` dotted numeric; `digest` and `resolvedVersion` are optional; unknown keys are refused).

Per service the result carries `kind` (`frankenphp`, `mariadb`, `valkey`, `postgres`, `meilisearch`, or `null` for an image outside the catalog prefix), `runningVersion`, the registry digests and `status` with a `reason`:

- `upToDate`: the container's image already has the candidate digest.
- `patchPending`: same release line (major.minor; for PostgreSQL the major alone, as its `18.2` is a patch of `18`) and a higher patch (`newerPatch`), or the same version in a new image (`sameVersionNewImage`).
- `minorOrMajor`: the candidate is another, higher release line (`differentLine`). Never offered as a patch.
- `unknown`: no candidate, no candidate digest or version, the running version could not be read, a candidate older than what runs, or an image Docker cannot inspect. Never reported as up to date.
- `manual`: not an image of the engine's catalog.

The running version comes from the image the container was created from (the OCI version label, then the official image's version variable), never from running anything in the container. FrankenPHP images report the PHP version, so without a matching candidate version they can only be `upToDate` or `unknown`. If Docker cannot list the stack, `inventory` is `unavailable` and there are no rows. Nothing is changed.

## `security.setPolicy`, `security.refresh`, `security.status`, `security.history`, `security.affected`

A check-only consumer of the public security feed. Nothing is fetched unless the
stored policy is `checkOnly`; the default is `off`. `security set-policy --mode
off|check-only --request-id <id>` writes the policy to the engine state root
(`security-updates/policy.json`; an unknown mode or file is reported as
`invalid` and never read as permission). `security refresh --request-id <id>` is
refused with `INVALID_INPUT` unless the policy is `checkOnly`, and otherwise
performs one check under a lock: a GET of `/feed/v1/index.json` on the origin
(`https://updates.orbden.com`, replaced by `ORBDEN_UPDATES_URL`; plain HTTP is
accepted only on loopback), then, for a higher `sequence`, a GET of the
manifest path named by the index. Requests carry `User-Agent: ops-engine` and
`If-None-Match` for the stored ETag; no identifier, cookie, inventory or result
is sent. Redirects are not followed, sizes are bounded (index 16 KiB, manifest
4 MiB), the manifest must match the index's size and SHA-256 before it is
parsed, the manifest path must be `/releases/...json` with plain characters, and
`sequence`, `publishedAt` and `expiresAt` must agree between the two documents.
The highest accepted `sequence` and its manifest hash are persisted; a lower
sequence, or another hash at the same sequence, is recorded as `replay` and
never moves the accepted state. A clock before 2024 or a feed published more
than five minutes ahead is `clockUnreliable`. An expired index is not accepted
(`expired`); a `304` does not extend `expiresAt`. The result is
`updated`, `unchanged`, `expired`, `unreachable`, `invalid`, `replay` or
`clockUnreliable`, with `freshness` `fresh`, `expired` or `unknown`.
`security status` reports the policy, the accepted revision (sequence, times,
advisory ids, titles, severities, statuses, revocation count), freshness and the
last check. Fixes in the manifest are not read, downloaded or run.

`security history [--limit N]` (1 to 200, default 50) lists the recorded checks,
newest first, without a request or a lock. Every `refresh` that ran (not one refused for the
policy) appends `{atUnix, result, sequence, manifestPrefix}` to
`security-updates/history.jsonl` (0600): the result word, the accepted revision at that time
and the first 12 characters of its manifest hash; no URL, body or error text. The file keeps
the newest 200 entries within 90 days. A line that cannot be parsed is skipped and counted in
`unreadableLines`; a file that cannot be read (or is over 1 MiB) is reported as
`available: false` with no entries, never as an empty history, and is not overwritten.

`security affected` answers which managed PHP runtimes (compose services `runtime-<n>` or `runtime-fp<n>-php<nn>` of the
`wcp` project) run an image that the accepted manifest's `docker.image.replace` rules name. It is
local and read-only: it reads the rules stored at the last accepted refresh (reduced to `sha256`
digests; a rule that is malformed, uses a tag or lists its own replacement is counted in
`skippedRules`) and asks the local Docker daemon about the stack. The image's registry digests
(`RepoDigests`) and platform decide, per rule: `affected` (a listed digest), `patched` (the
replacement's digest) or `unknown` (a digest the catalog does not name, no registry digest, a
platform the rule does not cover, an image that cannot be inspected). A runtime's verdict is the
worst of its rules; with no published rule for the component it is `noRule`, never "safe". If
Docker cannot list the stack, `inventory` is `unavailable` and there are no rows. Nothing is
applied, no request leaves the machine.

Each match also carries the rule's replacement (`toImage` as `repository@sha256:<hex>`,
`toDigest`) and `platforms`, so a client can show what would be applied; capabilities report
`features.securityImageReplace`.

`set-policy` also syncs the schedule: `check-only` writes the fixed systemd units
`wcp-security-refresh.service` and `.timer` (about hourly, `RandomizedDelaySec=10min`,
`Persistent=true`) and enables the timer; `off` disables and removes them. The result's
`timer` is `installed`, `removed` or `unavailable` (systemd is not the running init).

## `security.dockerImageReplace`

`security docker-image-replace --request-file <file> --request-id <id> [--idempotency-key <k>]`
applies one accepted `docker.image.replace` fix of the security catalog to one managed PHP runtime,
by hand. The root-owned request file is `{"fixId","service","sites":[...],"confirm":"RESTART <service>"}`;
unknown keys are refused, so the image can never come from the caller: it is the replacement of
the rule the engine accepted at its last refresh. `service` must be a `runtime-<n>` or `runtime-fp<n>-php<nn>` service, and
`confirm` exactly `RESTART <service>` (`sites` is the list the caller told the user would be
interrupted; it is recorded).

It refuses, without changing anything, unless the accepted catalog is fresh, the fix exists for
the `php-runtime` component, the replacement is a digest-pinned `ghcr.io/orbden/...` image
(another registry, a tag, or a rule accepted before the replacement was kept is refused), the
running container's real local image (its registry digests and platform, not its tag) is one the
rule lists, and the compose file's image for the service is a `${VAR:-default}` that `.env` does
not set. A runtime already on the replacement is a no-op (`changed: false`), so repeating the
request makes no further attempt. It then follows the `runtime.patchUpdate` sequence under the
same stack lock (stage, validate, pull, back up, replace only that service, wait for health) and
additionally checks that the running image's digest is the replacement's. Any failure restores
the previous compose file and image and reports it as such; a restored runtime is still affected,
so the advisory stays unresolved and `security.affected` says so. The result and the transaction
hold image references and the fix id only.

## `security.setAutomatic`, `security.runAutomatic`, `security.automaticStatus`

Automatic application of the accepted security fixes, by the engine, at one daily time of the server.
Off by default.

`security set-automatic --request-file <file> --request-id <id>`: the root-owned request file is
`{"enabled","hour","minute","confirm"}` (server local time; unknown keys are refused). Switching on needs
`confirm` exactly `AUTOMATIC SECURITY UPDATES` and the feed policy `checkOnly` (otherwise it is refused
with `conflict`: without the policy no feed is ever accepted). It stores the setting root-only at
`/etc/wcp/security-automatic.json` and writes or removes the fixed systemd units
`wcp-security-automatic.service` and `.timer` (`OnCalendar` at the given time; the result's `timer` is
`installed`, `removed` or `unavailable`). A new confirmation clears every block.

`security run-automatic --request-id <id>` (started by the timer): when the setting is on, the accepted feed is
fresh and the policy is `checkOnly`, every `php-runtime` runtime the feed names as affected (judged from the
running image's digests, as `security.affected` does) goes through the same replacement as
`security.dockerImageReplace` (health wait, previous image restored on failure), with the image taken from the
accepted rule, never from a caller. Nothing else is updated. A runtime whose state is unknown or that is already
patched is not touched. A fix that fails is recorded with the engine's short reason and blocked: the next run
skips it until the mode is confirmed again. A failure is also posted to the webhook channels of
`/root/.wcp/notify.conf`. The result is `{atUnixSecs, results:[{service, fixId, outcome, message?}]}` with
`outcome` one of `updated`, `alreadyCurrent`, `skipped`, `failed`; without a fresh feed the single result is
`skipped`.

`security automatic-status` (read-only): `{configured, automatic, timerInstalled}` with the stored setting, its
blocks and the last run.

## `security.baselineCapture`, `security.baselineCompare`, `security.baselineAccept`, `security.baselinePrune`

PHP code baseline: a SHA-256 map (relative path to hash, nothing else) of the
application's code files that an operator explicitly accepted. Each takes a
root-owned JSON request file (`--request-file`, `--request-id`; capture,
accept and prune also `--idempotency-key`). Common fields: `site` (the site's domain, the engine's site identifier for the journal),
`projectRoot` (absolute, inside a configured content root; its canonical form
is what is scanned and stored), `kind` (`wordpress`, `drupal`, `joomla`,
`laravel`; not for prune), optional `subsite` (a token; part of the identity).
Unknown fields and fields that do not belong to the operation are rejected.

Scope: files with the extensions `php`, `phtml`, `inc`, `module`, `install`,
`theme`, `phar` (case-insensitive), minus directories excluded per kind,
anchored at the project root (`*` is one segment, a leading `**/` matches at
any depth): WordPress `wp-content/uploads`, `wp-content/cache`,
`wp-content/upgrade`, `**/node_modules`; Drupal `sites/*/files`,
`sites/*/private`, `**/node_modules`, `vendor`; Joomla `cache`, `tmp`,
`administrator/cache`, `images`; Laravel `vendor`, `storage`,
`bootstrap/cache`, `**/node_modules`, `public/storage`. The scope text is
stored with a baseline; a baseline of another scope, root, kind or subsite is
not comparable (`unavailable`). Symlinks are never followed: directories are
opened one component at a time with `O_NOFOLLOW`, and a symlink with a code
name is recorded by the hash of its link text. Limits: 50 000 files, 256 MiB
read, 120 s. A limit, an unreadable or special file with a code name, a name
that cannot be recorded, or a file that still changes after three reads makes
the scan incomplete; incomplete is never a match.

Storage (below the state root, root-owned): `security-baselines/<domain>/`
(0700) with `index.json` (accepted, candidate, retained generations) and
immutable `gen-<n>.json` (0600), every write a temporary name plus `rename`;
files the index does not name (an interrupted write) are swept by the next
mutation. At most 3 generations are kept (accepted, candidate and the newest
others). Nothing but paths and hashes is stored; results never contain
absolute paths.

- `baselineCapture` scans under the project resource lock (the one deploy and
  CMS mutations take; held elsewhere gives `conflict`) and writes a new
  *candidate*. It never replaces the accepted generation. Result:
  `{generation, digest, complete, incompleteReason, stoppedAt, fileCount,
  bytesRead, acceptedGeneration, diffFromAccepted, journalRecorded}`.
- `baselineCompare` is read-only for the site. Optional `generation` selects
  a stored generation (default: the accepted one). `status` is `noBaseline`,
  `match`, `differs` (counts and at most 100 paths per `added`/`changed`/
  `deleted`, `truncated`), `incomplete` (`reason`, `stoppedAt`) or
  `unavailable` (`reason`: `baselineUnreadable`, `baselineIncomplete`,
  `scopeChanged`, `rootChanged`, `subsiteChanged`).
- `baselineAccept` (`generation`, `digest`, `actor`) makes the candidate the
  accepted generation. It refuses (`conflict`) when the digest is not the
  reviewed one or the code under the lock no longer matches the candidate, and
  (`invalid_input`) an incomplete or non-candidate generation.
- `baselinePrune` (`mode`: `candidate`, `superseded`, `all`; `actor`) removes
  stored generations.

Capture, accept and prune use the usual idempotency, transaction and audit
records and write a change journal entry (`security.baselineCapture`,
`security.baselineAccept`, `security.baselinePrune`: actor, site, generation,
counts; no paths, no content); `journalRecorded` is false when the journal
write failed. A successful update does not accept anything: the next compare
shows the difference until a new candidate is reviewed and accepted. Server-local
storage is not external evidence of host integrity.

A site rename keeps the baseline: `site.renameIdentity` (after the record has
moved) moves `security-baselines/<old>/` to the new domain. The copy is staged
beside it as `.moving-<new>` with every generation's `site` and `root`
rewritten (the root only when it is the record's old project root or below it),
renamed into place, and the old directory is retired with a second `rename` and
deleted. Nothing is overwritten (`conflict` when the new domain already has a
baseline) and an unreadable baseline fails the operation with the old one left
as it was; the result carries `baselineMoved` and `baselineRootRewritten`
(`false` with `baselineMoved` means the next compare says `rootChanged`). A
site without a baseline moves nothing, and a repeat finds nothing to move.

## `joomla.clearCache`

`joomla clear-cache` takes a root-owned JSON request `{projectRoot}`; unknown
fields are rejected. Joomla's console cannot clear every cache group
(`cache:clean` cleans only the default one), so the engine empties the
contents of `cache/` and `administrator/cache/` itself, descriptor-relative
through the engine's managed roots: both directories are opened without
following a symlink, children are entered the same way, and a symlink found
inside is unlinked, never followed. A root that is a symlink or not a
directory is refused (`invalid_input`) before anything is deleted; a missing
one counts as empty. The directories themselves, their owner and mode, the
shipped `index.html`, `.htaccess` and `web.config` at their top level, and
every other path (`tmp/`, `logs/`, sessions, the database) stay. `invalid_input`
when the project root has no `configuration.php`. Lock, idempotency,
transaction and audit as for the other site operations; the result is
`{removedEntries, removedBytes, completedAtUnixSecs}` (`removedBytes` counts
regular files) and a replay returns it without deleting again. Advertised as
`joomla.clearCache`.

## `cms.clearCache`

`cms clear-cache` takes a root-owned JSON request `{kind, container,
projectRoot, uid, gid}` where `kind` is `laravel`; unknown fields and other
kinds are rejected. After checking that `artisan` exists in the project root
(`invalid_input` otherwise) the engine runs a fixed argv as the site user
inside the site's container from the project root: `php artisan optimize:clear
--no-interaction` (compiled files, config, route, view and event caches and
the application cache store, so sessions kept in the cache store are dropped).
WordPress and Drupal keep `wordpress.boundedAction` (`cacheFlush`) and
`drupal.cacheRebuild`. Joomla is not a kind: its only native console command,
`cache:clean`, cleans just the default cache group, so Joomla has its own
operation, `joomla.clearCache`. Lock,
idempotency, transaction and audit as for the Drupal actions; the result is
`{kind, completedAtUnixSecs}` with no command output. Advertised as
`cms.clearCache`.

## `node.build`

An `insufficient_resources` error (a Rust build the server cannot carry, see
`kind: "rust"` below) means nothing was started.

`node build --request-file <root-owned JSON> --request-id <uuid>
[--idempotency-key <key>]` builds a Node.js project once, in throw-away
containers, and keeps the output directory as an engine-owned artifact. The
request is `{projectRoot, image, uid, gid, script?, outputDir?, memoryMb?,
timeoutSecs?, ignoreScripts?}`; unknown fields are rejected. `projectRoot` is
inside a configured content root. `image` is an allowed-registry reference that
carries a `@sha256:` digest: a tag alone is refused, so the build image never
moves. `uid`/`gid` are the site's non-zero identity. `script` (default
`build`) is an npm script name that does not start with `-` and must exist in
`package.json`; `outputDir` (default `dist`) is a relative directory of at most
four plain components; `memoryMb` is 512-8192 (default 2048), `timeoutSecs` is
60-3600 per container run (default 900); `ignoreScripts` adds
`--ignore-scripts` to the install; `server` (default `false`) keeps the output
directory under its own path (`dist/...`) next to `package.json` and
the project's lockfile in the artifact, which is the layout `node.deployApp`
needs, instead of making the artifact the contents of the output directory.

`kind` (default `node`) may be `rust`: a compiled application (Laravel Rust). The
request then also has `binary` (a Cargo binary name: letters, digits, `_`, `-`;
required) and `nodeImage` (a digest-pinned Node image for the asset step;
required when the project has a `package.json`); `image` is the digest-pinned
Rust image. `script`, `ignoreScripts` and `memoryMb` apply to the asset step
and `memoryMb` is only a ceiling. `outputDir`, `server` and `timeoutSecs` do
not apply. The project needs `Cargo.toml` and `Cargo.lock` (the build is
`--locked`). The staging copy leaves out `target`, `node_modules`, `.git`,
`.npmrc` and `.env*`. The steps are the asset build (the same install and
script as above, in the Node image) and one fixed `cargo build --release
--locked --bin <binary>` (no shell: `env` sets `CARGO_HOME`,
`CARGO_TARGET_DIR`, `CARGO_BUILD_JOBS`) in the Rust image, in the same sandbox.
**The limits come from the server, not from the request.** The engine reads
the memory the server can spare (`MemAvailable` minus the larger of 512 MiB and
a fifth of the server's memory, kept for the sites, at most 8 GiB), the
processors (one stays with the sites when there is more than one; one job per
GiB of memory) and the free disk next to the engine state. The time limit is
30 minutes at four jobs, longer for fewer (15 to 60 minutes). A server that can
spare less than 1536 MiB of memory or 4 GiB of disk, or whose numbers cannot be
read, is refused with `insufficient_resources` and a message that names the
numbers, before any file is copied or container started; the same request may
be sent again when the server has room. The artifact holds the binary as `app`
(mode 0755), `public/`, `resources/` and `storage/` (a mount point, empty if
the project has none).

The project needs `package.json` and exactly one lockfile (`invalid_input`
otherwise), and the lockfile names the package manager: `package-lock.json` is
npm, `pnpm-lock.yaml` is pnpm (run as `corepack pnpm`, the corepack of the Node
image) and `yarn.lock` is Yarn classic. Two lockfiles are refused instead of
guessed, and so is Yarn Berry (a `yarn.lock` with a `__metadata:` header, whose
Plug'n'Play layout has no `node_modules`). `projectRoot` may be a folder below
the site's root (a project in a subfolder); the artifacts are kept per project
root. It is copied into an engine-private staging directory, without
`node_modules`, `.git`, `.npmrc` and `.env*`, so the build never sees the site's
credentials. A symlink, special file or hard-linked file, a tree deeper than 32
levels, more than 50000 entries or 1 GiB is refused. The site's own files are
never written. Two fixed container runs follow, each without a shell: the install from the
lockfile (`npm ci --no-audit --no-fund`, `corepack pnpm install
--frozen-lockfile` or `yarn install --frozen-lockfile --non-interactive`) and
the script (`npm run`, `corepack pnpm run` or `yarn run <script>`); the tools'
caches live under `/tmp`. They run as the site identity
with all capabilities dropped, `no-new-privileges`, a read-only root file
system (a `/tmp` tmpfs and the staging directory are writable), a memory limit
with swap equal to it, a PID limit and reduced CPU shares; there is no Docker
socket and no host path other than the staging directory. The default Docker
network gives the build access to the package registry; it is not the stack's
backend network.

On success the output directory is copied (no links, at most 100000 entries and
2 GiB) into `<state>/node-build/<hash>/artifacts/<request-id>` and the staging
copy is removed; a build that leaves the directory missing or empty fails
(`invalid_input`). The newest three artifacts and ten logs per project are
kept. The result is `{buildId, artifactPath, outputDir, files, bytes, logPath,
durationSecs, completedAtUnixSecs}`; `logPath` is a root-only (0600) file with
the output of both runs, which never travels in the response or in an error
message. A failing run is `subprocess_failed` (`timeout` after a timeout) with a
message that names the phase and the exit code only; the container is removed
and no artifact stays. Resource lock per project root, idempotency,
transaction and audit as for `cms.clearCache`; a replay returns the recorded
result without building again. Publishing a static artifact is
`site.publishStatic`; this operation does not change any route. Advertised as
`node.build`.

## `node.deployApp`, `node.appStatus`, `node.restartApp` and `node.removeApp`

`adapter: "laravel-rust"` runs the artifact of a Rust `node.build` (see above):
the release is the artifact as it is (nothing is installed), the command is
`./app`, the environment is `SERVER_HOST=0.0.0.0` (see `backendNetwork`),
`SERVER_PORT=4321`, `APP_ENV=production`, `APP_DEBUG=false` (the caller's `env` may override the
last two; `SERVER_HOST` and `SERVER_PORT` are reserved), and `storage/` of the
release is the writable data directory (a mount at `/app/storage`). The health
check asks the application's own port for `healthPath` (default `/up`) and
needs a 200. Further fields, valid for this adapter only: `migrate` runs
`./app migrate --force` once in a one-shot container of the new release, after
the release is prepared and **before** the previous container steps aside, so
the old application serves during it; a migration that fails stops the deploy
with nothing else changed, and one that already ran is not undone by a later
failure. `queue` starts a worker (`./app queue:work`) and `schedule` a
scheduler (a loop that sleeps to the next minute boundary and runs
`./app schedule:run`; a run longer than a minute skips boundaries) as containers of
the same release named `<container>-queue` and `<container>-schedule`; each is
replaced with the old one kept aside until the deploy commits, restored if it
fails, and stopped and removed when a deploy no longer asks for it.
`backendNetwork` starts the containers on the managed stack's data network
(`wcp_backend`; the deploy is refused with `conflict` when it does not exist)
and joins the application to its own network, so it reaches its managed
database. Other containers of the data network (the PHP pools of other sites)
must not reach the application, so there it listens only on its address in its
own network: the container is created, joined to that network under the alias
`wcp-self-<requestId>`, then started; at every start it resolves the alias,
sets `SERVER_HOST` to that address and runs `./app` (no address, no start). The
health check uses the same alias, and the application does not listen on
loopback. An application that ignores `SERVER_HOST` is not isolated.

A Laravel Rust route additionally sets
`Cache-Control: public, max-age=31536000, immutable` on `/build/assets/*`
responses with status 200 or 304, and retries a connection it could not make to
the application for up to 15 s (`lb_try_duration`), so requests that arrive
while the container is replaced wait instead of getting a 502. Its containers
are created with a stop timeout 5 s above `SERVER_SHUTDOWN_TIMEOUT` (from `env`
or `secretEnv`; 20 s when absent; at most 80 s) and the health check starts at
a 1 s interval. `node.appStatus` adds `queue` and `schedule` (the state of each
container, `absent`, or null when docker could not be asked), and
`node.restartApp` and `node.removeApp` act on them too.

One container per Node.js application. `node deploy-app --request-file <root-owned
JSON> --request-id <uuid> [--idempotency-key <key>]` takes `{domain, projectRoot,
buildId | releaseId, image, uid, gid, adapter, memoryMb?, env?, secretEnv?}`;
unknown fields are rejected. `buildId` names a `node.build` artifact of
`projectRoot` made with `server: true`: the engine derives the artifact path
itself and refuses an artifact that lacks `package.json`, one lockfile or the
adapter's entry file. `releaseId` (instead of `buildId`; exactly one of the two)
is a manual rollback: it names a release the engine still keeps for the domain
(`releases` of `node.appStatus`), which starts again as it is, without a build or
an install, with the given image, limits and environment; a release that is gone
is `invalid_input`, and a rollback that fails leaves the live release and the
kept one in place. `adapter` is `astro-node` (`@astrojs/node` standalone, entry
`dist/server/entry.mjs`); the command is fixed by the adapter and never comes
from a request. `image` is a digest-pinned reference as for `node.build`.
`memoryMb` is 256-4096 (default 512). `env` and `secretEnv` map names
(`[A-Z][A-Z0-9_]*`, not `HOST`, `PORT`, `NODE_ENV`, `HOME`, `PATH`,
`NODE_OPTIONS`, `WCP_DATA_DIR` or `TMPDIR`) to values of at most 4096 characters
without control characters, at most 32 each and no name in both.

The engine checks that the ingress container is running and that the domain's
route is absent or already this operation's route (a route of another kind, a
disabled or a parked route is `conflict`). It copies the artifact into a release
directory, installs the production dependencies from the lockfile with the project's own
tool (`npm ci --omit=dev`, `corepack pnpm install --frozen-lockfile --prod` or
`yarn install --frozen-lockfile --production`) in the sandbox of `node.build`, creates the application's network
and joins the ingress to it, moves a previous container aside and starts the
application: the release is mounted read-only at `/app`, a data directory at
`/data`; the container runs as the given non-root identity with all capabilities
dropped, `no-new-privileges`, a read-only root file system and a `/tmp` tmpfs,
memory (swap equal) and PID limits, 65536 open files, a stop timeout
(20 s for Node; kept on the container), bounded logs, `--restart unless-stopped` and
a health check against its own port; it publishes no host port and shares a
network only with the ingress. `secretEnv` reaches the container through a
root-only env file that is removed as soon as the container exists; secrets are
never in argv, in the response, in the transaction state or in logs. The
engine waits until the health check passes, writes the domain's route through
`ingress.activateConfig`'s machinery (a reverse proxy to this container only,
compression, security headers on this route, immutable caching of `/_astro/*`;
the Laravel Rust form is described above)
and requests `/` through the ingress. Any failure removes the new container and
release, restores the previous container and route and reports the failing
step; if that undo itself fails the code is `ROLLBACK_INCOMPLETE`. The result
is `{domain, releaseId, container, network, image, port, health,
deployedAtUnixSecs}`. The stack and ingress locks are held, and idempotency,
transaction and audit are as for `node.build`.

Before the route is written the engine publishes the build's client files,
`dist/client` of the artifact, to `/var/lib/wcp-static/<domain>-assets/` (the
directory the ingress mounts read-only as `/srv/wcp-static`; files 0644,
directories 0755, symlinks and hard links refused). Pages and sources are left
out: dot files and names ending `.html`, `.htm`, `.php`, `.phtml`, `.mjs`,
`.cjs`, `.map`, `.sql`, `.sh`, `.env`. The route serves a request from there
when a file with that exact path exists, `/_astro/*` with the immutable cache
header and the rest (`favicon`, `robots.txt`, images) with `max-age=3600`, and
proxies every other request, and any file that is not published, to the
application, so a missing or stale copy never changes what the application
answers. A redeploy replaces the copy (staged beside it and swapped by
renames) but keeps the hashed `_astro/` files of the previous copy that are
younger than 30 days, so a page cached before the deploy still finds them;
`node.removeApp` deletes the copy. An artifact without `dist/client`
publishes nothing. A route written by an earlier engine (proxy only, or only
`/_astro/*` served) is this operation's route too, and `routeManaged` stays
`true` for it until the next deploy replaces it.

`node app-status --domain <domain>` is read-only: `{domain, state, health,
restartCount, oomKilled, lastExitCode, memoryLimitMb, startedAt, image,
releaseId, routeManaged, releases}`; `oomKilled` is docker's `State.OOMKilled`
(the kernel killed the last run for exceeding the memory limit; docker clears it
when the container starts again, so `restartCount` shows a later restart),
`lastExitCode` is the last exit code (137 is a kill) and `memoryLimitMb` the
limit in MB; `releases`
lists the kept release ids, newest first (the engine keeps the live one and the
one before it), and is `null` when the directory cannot be read. `state` is the
container state or `absent`; a value the engine could not read is `null`, and a
docker failure other than "no such container" is an error, never `absent`.
`node restart-app` (`{domain}`) restarts the container and waits for the health
check. `node remove-app` (`{domain, deleteData?}`) removes the route if it is
this operation's route (another route is left alone and `routeRemoved` is
`false`), the container and its network and the releases; the data directory
stays unless `deleteData` is `true`. Advertised as `node.deployApp`,
`node.appStatus`, `node.restartApp` and `node.removeApp`.

## Compiled applications: `adapter: "compiled"` and `kind: "go"`

Advertised as `node.compiledApp`. Any compiled web application that is not
Laravel Rust (a Go program, a plain Rust one) is built and run by the same
operations:

- `node.build` with `kind: "go"` builds a Go module: `go build -trimpath` of
  `package` (a relative Go package path such as `.` or `./cmd/web`; default `.`;
  never absolute, never `..`, never starting with `-`) into the binary `app`,
  with `CGO_ENABLED=0`, `GOFLAGS=-mod=readonly` and `GOTOOLCHAIN=local`. A
  `go.mod` that asks for a newer Go than the image has is refused by `go`, never
  fetched. `go.mod` is required; the module cache and the build cache live in the
  staging copy. The sandbox, the memory, processor and time limits (taken from
  the server, as for Rust) and the artifact layout (`app`, `public/`,
  `resources/`, `storage/`) are those of `kind: "rust"`. `binary` and
  `nodeImage` mean nothing to Go and are refused; `package` is refused for any
  other kind. A plain Rust program is built by `kind: "rust"` as before.
- **Build cache.** A `kind: "go"` or `kind: "rust"` build keeps the toolchain's
  caches between builds of the same project, so it compiles only what changed:
  Go's build and module caches, Cargo's registry and `target/`. They live in
  `node-build/<project hash>/cache/<go|rust>` and are mounted read-write at
  `/cache` of the sandbox (`GOCACHE=/cache/go-build`,
  `GOMODCACHE=/cache/go-mod`, `CARGO_HOME=/cache/cargo`,
  `CARGO_TARGET_DIR=/cache/target`). One cache per project, never shared: a
  project reads only what its own builds wrote. The engine throws a cache away
  whole, and the build log says why (`== cache ==`: `fresh`, `reused (N MiB)`,
  `reset: ...`), when the toolchain image changed, when it holds more than 4 GiB
  or 400000 entries, or when it cannot be read completely; links in it are
  never followed. A cache that cannot be prepared is skipped (the build runs in
  the staging copy as before, and the log says `unavailable`). It stays after
  `node.removeApp`; a build with another project root has its own.
- `node.clearBuildCache` (`ops-engine node clear-build-cache --request-file F
  --request-id U [--idempotency-key K]`, request `{projectRoot}`, unknown fields
  rejected; the key is accepted and not needed) removes the
  project's build caches (Go and Rust) whole: `{cleared, bytes}` (`cleared` is
  `false` when there was none; `bytes` is `null` when it was too large or odd to
  measure). Refused with `conflict` while a build of the same project runs.
  Artifacts, logs and staging copies are not touched; the next build starts with
  an empty cache. Advertised as `node.clearBuildCache`.
- `node.deployApp` with `adapter: "compiled"` runs the artifact as `./app` with
  the Laravel Rust container settings (read-only, no capabilities, its own
  network, the same stop grace, the retry of a connection that could not be made)
  but none of Laravel's: no `migrate`, `queue` or `schedule` (refused with
  `invalid_input`), no `APP_ENV`/`APP_DEBUG`, no `storage/` mount. The
  application listens on `PORT` and `SERVER_PORT` (4321; `HOST` and `SERVER_HOST`
  are `0.0.0.0`, see `backendNetwork`), may write to `/data` (`WCP_DATA_DIR`) and
  reads its release at `/app`. The health check asks `healthPath` (default `/`)
  and passes on any answer below 500. `backendNetwork` works as for Laravel Rust
  (the application must read `SERVER_HOST` to be isolated). `node.appStatus`,
  `node.restartApp`, `node.removeApp` are shared; `node.setCompanions` refuses a
  compiled application.
- Its route retries a connection for up to 15 s like Laravel Rust's, without
  `/build/assets` caching.

## `node.setCompanions`

`ops-engine node set-companions --request-file F --request-id U [--idempotency-key K]`
starts or stops the queue worker and the scheduler of the **running** Laravel
Rust release, and nothing else. The request is a deploy request of
`adapter: "laravel-rust"` that names the running release with `releaseId`
(not `buildId`) and carries the same `image`, `uid`, `gid`, `memoryMb`, `env`,
`secretEnv` and `backendNetwork` as the deploy, with `queue` and `schedule` as
the wish for each container. The engine keeps no secrets between requests: they
reach the containers through the same root-only file as at a deploy, removed at
the end. The application is not restarted, a container that already is as
asked (running when wanted, absent when not) is left alone, and an unchanged
request is a no-op.

Refused: `conflict` when `releaseId` is not the release the application
container runs, when the application is not running or when `backendNetwork` is
asked and the network does not exist; `invalid_input` for a `buildId`,
another adapter or a domain that is not deployed. A container that fails to
start is undone as at a deploy (the old one comes back), and the application
keeps running. The result is `{domain, queue, schedule, changedAtUnixSecs}`;
`queue` and `schedule` are docker's own word, `absent`, or null when docker
could not be asked. Advertised as `node.setCompanions`.

## `node.cloneApp`

`ops-engine node clone-app --request-file F --request-id U [--idempotency-key K]`
makes a second, independent Laravel Rust site from a deployed one. The two
share no storage and no database.

The request is a `node.deployApp` plan of the new domain (`domain`,
`projectRoot`, `image`, `uid`, `gid`, `memoryMb`, `env`, `secretEnv`, `queue`,
`schedule`, `backendNetwork`, `healthPath`; no `buildId`, `releaseId`,
`adapter` or `migrate`) plus `sourceDomain`, `sourceRoot` and optionally
`database` (`engine` `mariadb` or `postgres`, `container`, `rootPassword`,
`source`, `target`, `user`, `password`). The caller creates the empty target
database and its role first. The response is that of `node.deployApp`.

- The source must run a Laravel Rust release. The new domain must be unused: no
  route, container, kept release or data, and an absent or empty directory.
- Copied: the release the source runs; the project directory without
  `node_modules`, `target` (beside a `Cargo.toml`) and `.env` files other than
  `.env.example`; `storage/`; the database content. A symbolic link that leaves
  its tree is refused.
- Consistency: the source's application, worker and scheduler are paused while
  the database is dumped and `storage/` is copied, then unpaused. Requests wait.
  Nothing of the source is written.
- The dump is loaded as the new role. A view, trigger or extension that needs
  another role makes the clone fail.
- A failure removes everything made under the new domain. The database and the
  role stay with the caller.
- An interrupted clone leaves `node-app/<domain>/clone-pending.json`;
  `node.recoverClones` (`ops-engine node recover-clones --request-id U`),
  `site.reconcile` (without a target) and the next clone of that domain unpause
  the source and remove the half-made copy. A running clone holds its lock and
  is reported `busy`. Until then the source can still be paused. The result is
  that of `site.reconcile` (`rolledBack`, `busy`, `needsAttention`; `destRoot`
  is the domain).
- Passwords and secret values are only in the request file and the client's
  environment, never in argv, the response, logs or the journal.

## `cms.maintenance`

`cms maintenance` takes a root-owned JSON request `{kind, state, container,
projectRoot, uid, gid}` where `kind` is `joomla` or `laravel` and `state` is
`on` (site offline) or `off`; unknown fields, other kinds and any other state
are rejected. After checking the CMS entry point (`cli/joomla.php`, `artisan`;
`invalid_input` otherwise) the engine runs a fixed argv as the site user
inside the site's container from the project root: Joomla `php cli/joomla.php
site:down|site:up` (Joomla edits `configuration.php` itself), Laravel `php
artisan down --secret=<token>|up`. Nothing is run when the project is already
in the requested mode. The mode is read back (`offline` in `configuration.php`;
`storage/framework/down`) and anything but the requested mode fails with
`SUBPROCESS_FAILED`, so an unreadable state is never reported as done. The
result is `{kind, maintenanceMode, changed, secretIssued,
completedAtUnixSecs}` with no command output. Laravel `on` that changed the
mode is a `secretResult`: the engine-generated bypass token is returned once as
`bypassSecret` (visit `/<token>` to get past the 503) and never stored; a
replay carries `alreadyIssued: true` and no token. Lock, idempotency,
transaction and audit as for the Drupal actions. Advertised as
`cms.maintenance`.

## `cms.safeMode`

`cms safe-mode` ("disable all extensions") takes a root-owned JSON request
`{kind, state, container, projectRoot, documentRoot?, uid, gid}` where `kind`
is `wordpress`, `drupal` or `joomla`, `state` is `on`, `off` or `status`, and
`documentRoot` is required for Drupal and forbidden for WordPress and Joomla
(`projectRoot` is the Joomla root). Unknown fields, other kinds and states are rejected.

WordPress `on` reads the active plugins (`wp plugin list --status=active`),
writes them to a saved list in the engine's own state directory, then runs
`wp plugin deactivate --all`, all with `--skip-plugins --skip-themes` so a
broken plugin cannot stop the command. The result must read back as no active
plugins; otherwise the previous plugins are re-activated and the list removed
(kept if that fails too). A multisite install is refused with `invalid_input`.
`off` re-activates exactly the saved plugins that are not active and removes the
list only when all of them read back as active; otherwise it fails with
`SUBPROCESS_FAILED` and keeps the list, so the restore can be retried. `on`
while already on changes nothing (`conflict` if plugins were activated since).

Drupal `on` records the previous maintenance mode and the enabled modules (for
the record, nothing is disabled or uninstalled) and turns maintenance mode on
(`state:set`, `cache:rebuild`, read back); `off` puts the maintenance mode back
to the recorded value, so a site that was already in maintenance stays there.

Joomla has no console command to switch extensions, so the engine runs a fixed
inline `php -r` script in the runtime container as the site user (plan on
stdin, as `site.adminUsers` does) that boots Joomla's own framework and uses its
database API. The engine never reads configuration.php, the credentials or the
table prefix. Only `#__extensions` rows with `type = 'plugin'`, `protected = 0`
and `locked = 0` that Joomla's own `ExtensionHelper::checkIfCoreExtension` does
not list as core (third-party plugins; Joomla ships unlocked core plugins such
as schemaorg, so `locked` alone is not enough) are read or updated, with
`enabled`, by integer id. `on` saves the enabled plugins (id and
`folder/element`) before touching anything, sets `enabled = 0` for exactly those
ids and reads back that none of them is enabled (otherwise it re-enables them
and removes the list, or keeps it if that fails). `off` sets `enabled = 1` for
the saved ids that are disabled and removes the list only when every saved id
reads back as enabled (else `SUBPROCESS_FAILED`, list kept). Plugins that were
already disabled stay disabled. Joomla's `com_plugins` cache is cleaned on a
best-effort basis. `extensions` holds `folder/element`.

`status` only reads the saved list. The result is `{kind, safeMode, changed,
extensions, maintenanceMode, savedAtUnixSecs, completedAtUnixSecs}` with no
command output. Lock, idempotency, transaction and audit as for the Drupal
actions. Advertised as `cms.safeMode`.

## `drupal.installDrush`

`drupal install-drush` takes the same request as the other Drupal actions
(without `state`). Drush is installed per project, never globally: when the
project has no executable `vendor/bin/drush` but has a `composer.json`, the
engine runs `php /opt/wcp-tools/composer/current/composer.phar require
drush/drush` inside the site's container as the site user, with a fixed argv
(`--no-interaction --no-ansi --no-progress --no-scripts --quiet`) and a
throwaway `COMPOSER_HOME`/cache under `/tmp`. It then runs `drush --version`
to prove the result works. The managed Composer (`tool.install --tool
composer`) must be installed on the host first (`dependency_unavailable`
otherwise); a project without `composer.json` is `invalid_input`. The result
carries `changed: false` when Drush was already there (no Composer run).

## `agent.activateBruteforceConfig`

`agent activate-bruteforce-config` accepts a root-owned JSON request with the
complete typed `wpLogin` and `caddy` jail configuration. Every numeric
threshold must be within `1..=1_000_000`. The engine renders the fixed env-file
shape itself and atomically replaces `bruteforce-config.env` through a
directory capability rooted at `/root/.wcp`.

## `db.provisionPostgres`

`db provision-postgres` accepts a root-owned JSON request containing a
validated container name, database identifier, and PostgreSQL root password.
The engine invokes a fixed `psql` command with `ON_ERROR_STOP` and sends both
the password and generated `CREATE DATABASE` statement through stdin. Neither
the credential nor caller-provided command fragments appear in process argv.

## `db.dropPostgres`

`db drop-postgres` accepts a root-owned JSON request containing a validated
container name, database identifier and PostgreSQL root password. The system
databases `postgres`, `template0` and `template1` are rejected. The engine uses
the fixed `DROP DATABASE <identifier> WITH (FORCE)` operation, which closes
active sessions as part of the drop instead of exposing a terminate/drop race.
The password and generated SQL travel only over stdin.

## `db.provisionPostgresUser`

`db provision-postgres-user` creates a validated login role and may grant it
access to one validated database. The `postgres` role and the reserved `pg_`
namespace are rejected. Role creation and the optional grant share one SQL
transaction. With a database, the role also gets `GRANT ALL ON SCHEMA public` in
that database, because PostgreSQL 15 and later let only the database owner
create objects there; the database owner is not changed. That grant runs in the
same `psql` session right after the commit (`\connect` cannot run inside a
transaction), so a failure of it fails the operation (recorded and replayed as
failed) while the role and its database grant already exist: the caller undoes
them with `db.dropPostgresUser`. Root and user passwords, together with generated SQL, travel only
over stdin and never appear in process argv or persisted transaction state.

## `db.dropPostgresUser`

`db drop-postgres-user` removes one validated role. The `postgres` role and
the reserved `pg_` namespace are rejected before execution. The root password
and fixed `DROP ROLE` statement travel only over stdin; PostgreSQL dependency
errors fail closed without attempting ownership reassignment or cascading
object deletion.

## Exit status

An envelope with `ok: true` exits with status 0. An envelope with `ok: false`
exits with a non-zero status. CLI parsing errors occur before an operation is
selected and are currently emitted by the argument parser on stderr.

If an operation result cannot be serialized, the engine returns an unsuccessful
envelope with code `INTERNAL_SERIALIZATION_ERROR`. It does not emit a partial
result or panic while constructing the response.

## Error taxonomy

Protocol version 1 reserves these stable codes:

| Code | Meaning |
| --- | --- |
| `INVALID_INPUT` | The request failed validation before work began. |
| `UNSUPPORTED_PLATFORM` | The host platform cannot run the requested operation. |
| `DEPENDENCY_UNAVAILABLE` | A required local executable or service is unavailable. |
| `CONFLICT` | Another operation or current state prevents this request. |
| `TIMEOUT` | Work exceeded its documented time bound. |
| `CANCELLED` | Cancellation was accepted before the operation completed. |
| `SUBPROCESS_FAILED` | A bounded external process exited unsuccessfully. |
| `INTERNAL_SERIALIZATION_ERROR` | A result could not be encoded safely. |
| `INTERNAL` | An unexpected internal failure occurred. |
| `ARTIFACT_FETCH_FAILED` | A release manifest or binary could not be downloaded (`engine install`). |
| `ARTIFACT_VERIFICATION_FAILED` | A downloaded manifest or binary failed signature, checksum, or version verification (`engine install`). |
| `ARTIFACT_NOT_RUNNABLE` | A verified binary did not run on this host during its pre-activation smoke test, so it was rejected before anything was activated (`engine install`). |
| `ROLLBACK_INCOMPLETE` | The operation failed and the engine could not finish undoing its work (`site.migrateRuntime`); the journal stays for `site.reconcile`. A compensated failure keeps the failing step's own code, so this code alone tells a client the outcome is not known to be clean. |

`agent.installFromRegistry` refuses with `DEPENDENCY_UNAVAILABLE` when the
agent needs engine operations, helper commands or tools this host lacks, and
sets `details` to `{"kind": "operations" | "helpers" | "tools", "missing":
["name", ...]}`: the names are the registry's validated requirement
identifiers. Every other refusal of that operation has `details: null`.

Error messages are safe summaries for operators, not stable API values. The
optional `details` object is `null` unless an operation documents an allowlisted
shape for its error code. It must contain identifiers, limits, or state needed
for recovery—not command lines, environment variables, unrestricted paths,
subprocess output, or secret-bearing input.

## Warning taxonomy

Warnings ride alongside a successful (`ok: true`) response — the operation's
primary effect happened, but something adjacent to it needs attention.

| Code | Meaning |
| --- | --- |
| `UNSUPPORTED_PLATFORM` | `doctor` found a dependency check that cannot run on this host's platform. |
| `DEPENDENCY_UNAVAILABLE` | `doctor` found a required local executable or service missing. |
| `TRANSACTION_RECORD_INCOMPLETE` | A mutation completed and its reported state really changed, but its transaction record could not be persisted afterward. The result is genuine; only the durable bookkeeping is in question. |
| `INSTALL_STATE_RECORD_INCOMPLETE` | An `engine install`/`engine rollback` completed - the binary at `/usr/local/bin/ops-engine` really was switched - but the record naming the active and rollback-able versions could not be written afterward. Operationally significant: until repaired, `engine rollback` restores the version named by the stale record, not the one just replaced. |

## Doctor semantics

`doctor` is a diagnostic query. A successful diagnostic execution returns
`ok: true` even when the host is not ready. Consumers must inspect
`result.ready` and individual dependency checks:

- `passed`: the dependency executed successfully;
- `missing`: the executable could not be started;
- `failed`: it started but did not complete successfully;
- `timedOut`: the check exceeded its two-second bound.

An unsupported platform or unavailable dependency makes `ready` false and adds
a machine-readable warning. These conditions become operation errors only when
a requested operation requires the missing capability.

## `site.recoverDeployment`

`site recover-deployment --site-id <uuid> --request-id <uuid>` reconciles the
original `site.deploy` or `site.rollback` transaction. It never runs deploy,
rollback, Git, validation hooks, or another release switch. The command takes
the same site mutation lock and refuses a live owner, including an owner with
the same request id. A finished request returns its recorded outcome unchanged.

New deploy/rollback attempts save a checkpoint before staging: original request
and site identity, operation, previous release, target release and, for deploy,
the immutable revision. They keep the lock until the outcome has been saved.
An unresolved checkpoint blocks subsequent deploy/rollback attempts. Recovery
compares `current` with that checkpoint: the target proves activation and
commits the stored identity; the previous release proves interruption before
activation and records `CANCELLED`. A missing/corrupt checkpoint, changed current
link, or unsupported layout is refused;
legacy interrupted requests still need manual investigation. If the requested target was already active before an interrupted rollback, recovery records an unchanged, cancelled attempt rather than claiming a new activation. Recovery never
removes staged content or changes the active link.

`operation.status` and `operation.list` add optional `recoveryAction`:
`"site.recoverDeployment"` only for an inactive incomplete deployment with a
readable matching checkpoint. This is an offer to explicitly reconcile, not
permission to retry the mutation. Recovery validates all checkpoint identities
again while holding the lock. A recovered success includes `recovered: true`;
its `activatedAtUnixSecs` is the time recovery verified the active release.
Completed checkpoint files are pruned with their transaction records.

## `stack.deploy` and existing site configs

After the stack is up, and still under the stack lock, `stack.deploy` replaces
the earlier static cache block (a year, `immutable`, for every static file) in
each site's process `Caddyfile` with the current one. Only that exact text is
replaced. A running pool's site is validated, restarted and probed, and gets its
earlier file back if it does not answer; a stopped pool reads the new file when
it starts. The result carries
`siteConfigs: {"updated": [domain], "failed": [domain], "incomplete": bool}`.
A failed site does not fail the deploy and is tried again by the next one;
`incomplete` means some site directories could not be read.

The current rules: `build/assets/<name>-<8 character hash>.<ext>` is
`public, max-age=31536000, immutable`; every other static file is
`public, max-age=3600, must-revalidate`.

## `stack.setSiteStaticCache` and `stack.readSiteStaticCache`

`stack set-site-static-cache --runtime-id <id> --domain <domain> --port <port>
--duration <default|6h|1d|1w|1m> --request-id <uuid>` sets how long browsers may
keep one PHP site's static files. `default` is the one hour above. The others
send `public, max-age=<21600|86400|604800|2592000>, must-revalidate`; hashed
build assets stay immutable for a year either way. The choice is the file
`static-cache.caddy` in the site's service directory, imported by its process
`Caddyfile`, so rewriting the `Caddyfile` keeps it and `site.migrateRuntime`
carries it. The operation validates, restarts and probes the site process and
restores the previous files on failure (`INVALID_INPUT` for a `Caddyfile` whose
static cache block is not the engine's, which is left alone).

`stack read-site-static-cache --runtime-id <id> --domain <domain>` returns
`{"duration": "default"|"6h"|"1d"|"1w"|"1m"|"unknown"}`. `unknown` means the
files are not ones the engine wrote; it is not the default.

## `stack.recoverDeploy`

`stack recover-deploy --interrupted-request-id <uuid> --request-id <uuid>`
rolls back a `stack.deploy` that died after it changed the live files. It is
the rollback the next `stack.deploy` runs first, offered on its own: it takes
the shared stack lock (a held lock is `CONFLICT`), requires the journal on the
server to belong to `--interrupted-request-id` (another request's journal is
`CONFLICT`), restores the previous files, brings them up and checks that the
ingress publishes its ports. An interrupted first deploy takes its new
containers down (never their volumes) and removes its new files. The
interrupted transaction is marked `FAILED` (`CANCELLED`) and the journal is
removed. It never deploys, pulls or validates anything and takes no secrets.

The result is `{"recovered": true}`; with no journal left (already recovered,
or never interrupted) it is `{"recovered": false}` and nothing runs. A rollback
that cannot finish returns `CONFIG_RECOVERY_FAILED` and keeps the journal, so
the call can be repeated.

`operation.status` for a `stack.deploy` adds `recoveryAction:
"stack.recoverDeploy"` only for an inactive `IN_PROGRESS` record whose journal
is present and names that request.

`operation.incomplete` names `stack.recoverDeploy` as `recoveredBy` for the same
record. With the `failpoints` feature and `WCP_FAILPOINT=stack.afterActivate`
the engine kills itself right after the files are swapped, which is how the
workflow tests produce this state.

## `stack.ensureDataService`

`stack ensure-data-service --service postgres-<major> [--profile <profile>]
--request-id <uuid>` starts one PostgreSQL line of the managed stack
(`docker compose [--profile <profile>] up -d <service>`) and waits until its
healthcheck reports `healthy`, under the shared stack lock (a held lock is
`CONFLICT`). Each line is its own Compose service with its own data volume; the
operation never touches the data of another line and never migrates anything.

`--service` must be `postgres-` followed by two or three digits; any other
service (the ingress, a runtime pool, MariaDB) is `INVALID_INPUT`. `--profile`
is optional and must be `postgres` or the same name as the service, which are
the profiles the stack template gates the lines behind; anything else is
`INVALID_INPUT`. A service the Compose file does not define fails the `up` as
`SUBPROCESS_FAILED`. A line that does not become healthy in time is `TIMEOUT`
and a replay of the same idempotency key returns the recorded failure. The
result is `{"service": "...", "healthyAtUnixSecs": n}`. A service that is
already healthy is left running. No secret travels in this request.

## `stack.stopDataService`

`stack stop-data-service --service postgres-<major> --request-id <uuid>` stops
one PostgreSQL line (`docker compose stop <service>`) under the shared stack
lock (a held lock is `CONFLICT`), but only when the line is empty. Inside the
running line the engine counts the databases other than `postgres`,
`template0`, `template1` and the bootstrap database (`POSTGRES_DB`), and the
user tables of the bootstrap database. Any database or table means the line is
left running and the result says so. A line that cannot be asked (the count
fails or is unreadable) is left running too: an unknown answer is never
treated as empty. A line that is not running reports `stopped: true` without
running anything.

`--service` follows the same rule as `stack.ensureDataService`; anything else
is `INVALID_INPUT`. The result is `{"service": "...", "stopped": bool,
"databases": n, "bootstrapTables": n, "completedAtUnixSecs": n}`. The caller
decides what a refusal means; the engine does not know which sites a line
serves, only what it holds. No secret travels in this request or its result.

## `backup.discardPartial`

`backup discard-partial (--database <name> | --import | --trigger |
--delete-scope <sha256>) --interrupted-request-id <uuid> --request-id <uuid>`
closes a `backup.createDatabase` (`--database`; the scheduled run records the
same operation), `backup.importRemote` (`--import`), `backup.triggerNow`
(`--trigger`) or `backup.delete` (`--delete-scope`, the scope directory name:
the SHA-256 of the path, 64 lowercase hex) that died. Neither can be resumed:
each streams into a file named after its own request id
(`<database>_<time>.sql.partial-<id>` in `/root/db-backups`,
`<id>_<name>.partial` in the imports directory) and publishes it by a final
rename. The command takes the scope's lock (held by a live original: `CONFLICT`),
requires the named transaction to be an `IN_PROGRESS` backup of that kind
(`CONFLICT` for another operation, `NOT_FOUND` for none), removes only that
request's plain partial file(s) (never a symlink, another request's file or a
finished backup) and marks the transaction `FAILED` (`CANCELLED`). It never
starts a backup. The result is `{"closed": true, "filesRemoved": 1}`; for a
transaction that is no longer in progress it is `{"closed": false,
"filesRemoved": 0}` and nothing is touched.

A trigger or a deletion has no partial output (the agent has its own lock and
cleanup; a deletion removes one file in one step), so for those nothing is
removed and the record is closed with the message that its outcome was not
confirmed. The agent's own work is not stopped. With the `failpoints` feature,
`WCP_FAILPOINT=backup.trigger.beforeRun` and `backup.delete.beforeRemove` kill
those operations after their transaction starts, which is how the workflow tests
produce these records.

`operation.status` (database scope) and `operation.incomplete` name
`backup.discardPartial` for such records. With the `failpoints` feature,
`WCP_FAILPOINT=backup.afterPartialCreate` kills `backup.createDatabase` right
after the partial file is created.

## `backup.recoverConfig`

`backup recover-config --interrupted-request-id <uuid> --request-id <uuid>`
rolls back a `backup.activateConfig` that died after it started changing the
live files. Before its first live write the activation saves, under
`recovery/<request id>/` in the `backup-activate` state scope (root-only), a
journal with its phase (`begin`, `files`, `crontab`), the previous content and
mode of each of the five managed files, and root's previous crontab. Recovery
takes the scope lock (a live original is `CONFLICT`), requires the named
transaction to be an `IN_PROGRESS` activation with a journal (`CONFLICT` when
there is none: a record from before the journal cannot be proven and needs a
person), puts the previous files back (a file that did not exist is removed),
puts the previous crontab back (or removes it when there was none) when the
crontab install had started, removes the staging directory, marks the
transaction `FAILED` (`CANCELLED`) and drops the journal. It never activates
anything and takes no secrets. A rollback that cannot finish returns
`CONFIG_RECOVERY_FAILED` and keeps the journal so the call can be repeated.

The result is `{"recovered": true, "filesRestored": 5, "crontabRestored":
true}`; for a transaction no longer in progress it is `{"recovered": false,
...}` and nothing is touched. `operation.status` and `operation.incomplete`
name `backup.recoverConfig` for such records. With the `failpoints` feature,
`WCP_FAILPOINT=backup.activate.afterFiles`, `backup.activate.beforeCrontab` and
`backup.activate.afterCrontab` kill the activation at those points.

## `site.inspectBackup`

Reads a backup of a WordPress, Joomla, Drupal or Nextcloud site and says what it
is. It changes nothing and takes no request file:

```console
ops-engine site inspect-backup --request-id <uuid>
```

The panel stages `<request id>.db.sql.gz` (a database dump) and
`<request id>.files.tar.gz` (the site tree at the archive root) in
`/etc/operations-engine/staging`, root-owned, mode `0600`, one link, and removes
them itself afterwards. Both files are hashed; the dump is streamed through a
bounded reader; the archive is walked by the same reader the importers extract
with, so an escaping symlink, a hardlink, a device, an absolute or `..` path,
more than 1,000,000 entries, 20 GiB of files or a 10 GiB dump is refused here
and not after a site was created.

Result:

```json
{
  "application": "wordpress",
  "schemaVersion": 1,
  "inspectionId": "<request id>",
  "sourceDomain": "old.example.com",
  "databaseName": "old_db",
  "tablePrefix": "wp_",
  "applicationVersion": "6.7.1",
  "database": {"file": "db.sql.gz", "bytes": 1, "sha256": "..."},
  "databaseUncompressedBytes": 1,
  "files": {"file": "files.tar.gz", "bytes": 1, "sha256": "..."},
  "fileEntries": 1,
  "fileContentBytes": 1,
  "createdAtUnixSecs": 1
}
```

`application` is the one whose version file and configuration file are both at
the archive root (`wp-includes/version.php` and `wp-config.php`;
`libraries/src/Version.php` and `configuration.php`; `core/lib/Drupal.php` and
`sites/default/settings.php`; `version.php` and `config/config.php`). Zero or two
matches are refused. The table prefix is the one of the shortest table of the
application's kind in the dump (`options`, `extensions`, `key_value`,
`appconfig`); Drupal may have none. `sourceDomain` is only read for WordPress
(the `siteurl` row) and is `null` for the others: unknown, not "none".
`databaseName` is `null` when the dump names no database. A WordPress multisite
dump (a `<prefix>blogs` table) is refused. Failures are `invalid_input` with the
reason in the message; a missing, group-readable, linked or foreign-owned file is
`invalid_input` too.

The result feeds `wordpress.migrateImport`. Despite its name, that operation
takes an optional `application` in its plan (`wordpress`, the default, `joomla`
or `drupal`; `capabilities` lists them as `backupImportApplications`). Its
manifest is this result with `wordpressVersion` for `applicationVersion` and
`exportId` for `inspectionId`; `sourceDomain` is the old address for WordPress
and must be empty for the others. The import is the same for all of them
(snapshot of the target database, the old directory moved aside, bounded
extraction, the dump, rollback on any failure); only the settings step and the
final probe differ:

| Application | Settings step | Probe before commit |
| --- | --- | --- |
| `wordpress` | `wp config set` for `DB_NAME`, `DB_USER`, `DB_PASSWORD`, `DB_HOST`, then `search-replace` of the old address | `wp core is-installed` |
| `joomla` | the engine edits `configuration.php` (`db`, `user`, `password`, `host`, and the log, tmp and cache paths under the new root; a non-empty `live_site` is cleared) | `php cli/joomla.php extension:list` |
| `drupal` | an override block appended to `sites/default/settings.php` (database, trusted host pattern of the new address); a file that closes PHP with `?>` is refused | `drush status`: the new database, connected, bootstrapped |

A settings file that is not in the plain shape fails closed with
`invalid_input` and the site is restored. Nextcloud is recognised by
`site.inspectBackup` but not imported: its user files live outside the site
tree, so a backup of the tree alone would give a site without its data.

## `site.create` and `site.recoverCreate`

`site create --request-file <root-owned JSON> --request-id <uuid>
--idempotency-key <key>` creates a new PHP site in the managed WCP stack. The
closed JSON plan has `domain`, `runtimeId`, optional `relativeRoot` and Compose
`profile`, `workerMode` (default false), and `workerCount` (1–64, default 4).
The content root is derived from the sole configured content root and domain;
absolute paths and existing directories, routes (including parked/disabled
routes), identities, services and execution configs are refused. This first
slice does not adopt an existing tree or provision a database.

One engine invocation allocates a new Unix identity, prepares the private
root, ensures the runtime, writes its supervised service and execution
config, proves the runtime serves the site, then publishes ingress and
verifies through ingress. Mutations reuse the existing typed operations.
The per-domain scope is `site-create/<domain>`. The same idempotency key and
plan replay the recorded result; a changed plan conflicts. A pending journal
blocks a new creation even with another key.

A durable journal precedes each mutation boundary. Failure compensates in
reverse order: remove the hash-guarded route, remove the matching execution
config, stop/remove the matching service, remove only an empty root owned by
the allocated identity, then release the identity. Ownership comes from the
nested allocation transaction, not from domain-name coincidence. Modified
configurations, non-empty roots and unproven nested outcomes are retained
with a visible incomplete transaction and journal. A started runtime pool is
kept running; recovery never stops a shared pool.

`site recover-create --domain <domain> --request-id <uuid>` explicitly
compensates an interrupted attempt while holding its domain mutation lock.
If verification completed and its completion checkpoint was saved, recovery
records success instead of undoing the healthy site. A live lock, foreign
identity or changed artifact is refused. Retrying recovery is safe; it does
not repeat the creation. `operation status` and `operation list` accept
`--create-domain <domain>` as an exclusive scope selector. Status/list offer
`recoveryAction: "site.recoverCreate"` only for an inactive incomplete
transaction with a readable matching journal.

The desktop persists request identity before dispatch and reads the remote
outcome after timeout/reconnect. It does not orchestrate these steps or run
compensation over SSH. The optional database provisioning flow remains a
separate desktop-owned scope; it is not part of this composite.

## `site.publishStatic`, `site.staticStatus` and `site.recoverStatic`

`site publish-static --request-file <root-owned JSON> --request-id <uuid>
--idempotency-key <key>` publishes a prebuilt static directory as a site. The
closed plan has `domain`, `sourcePath` (an absolute directory below a configured
content root, reached without symlinks) and `spaFallback` (default false). No
build command or application runtime is executed.

The engine copies the tree with no-follow handles into private staging under
bounded entry, depth and size limits, refuses hidden files (except
`.well-known`), dependency directories, hard links, symlinks, manifests and
non-static extensions, validates the copy, adds a `wcp-release.txt` marker,
makes it read-only and moves it into `/var/lib/wcp-static/<domain>/releases/<id>`.
The atomic `current` switch and a managed Caddy route follow. The ingress must
mount that root read-only at `/srv/wcp-static` and expose no application
content; otherwise the operation fails closed before any change. A route not
generated by this operation, and parked or disabled routes, are refused. Success
requires an HTTP probe through ingress that returns the new release marker.

The same idempotency key and plan replay the recorded result; a changed plan
conflicts. A failed or interrupted publication is not retried silently:
`site static-status --domain <domain> --request-id <uuid>` reads the recorded
outcome, and `site recover-static` with the same arguments restores the previous
release and route under the domain lock and requires the serving probe to pass.
A completed transaction's leftover checkpoint is removed without rolling back.

### Protected offline database restore

`db restore-protected --request-file <root-owned-0600.json> --request-id <uuid>
--idempotency-key <key>` implements `db.restoreProtected`. The closed request is
`{dbType: "mariadb"|"postgres", database, container, filePath, rootPassword,
confirmOffline: true}`. Applications, queues and other writers must be stopped
before confirming; the engine's database lock does not stop external writers.
Only trusted, single-database SQL/plain gzip dumps are supported. SQL executes
with administrative privileges; this is not a sandbox and changes to other
databases, roles or external effects are outside compensation. System databases
are refused. Credentials travel through the private request and child environment,
never argv, transaction state, error output or audit.

The engine stages a private plain input and verifies gzip decompression before
mutation, then streams a complete logical snapshot (MariaDB routines/events/
triggers; PostgreSQL create/clean metadata) into `db-restore/<database>/snapshots/`
with mode 0600 under a 0700 directory. It syncs the snapshot and a SHA-256-bound
pending marker before import. A successful client exit and a fresh `SELECT 1`
probe are required for success; this verifies connectivity, not application
health. A private fixed client script records completion inside the immutable container;
a nonzero Docker CLI exit is not accepted as proof that SQL stopped. Only a
proven rejected import or failed post-import probe triggers a
separate, uncancelled snapshot restore and another connection probe. Successful
compensation records the original as failed, not successful. Snapshot restores
replace the target database, removing objects created by a partial import;
PostgreSQL recovery terminates sessions connected to that database first.

An import timeout, cancellation, lost client process, failed compensation or
invalid checkpoint returns `DATABASE_RECOVERY_REQUIRED`, retains the snapshot
and leaves the original transaction unresolved. Killing `docker exec` does not
prove the in-container client stopped, so the engine does not race automatic
rollback with it. Both protected and legacy `db.restore` refuse a pending
protected restore in that database scope. `operation status --database` and
`operation list --database` expose `db.recoverRestore` as an explicit next action.

After confirming every prior import and compensation client in this database scope has stopped, use
`db recover-restore --request-file <root-owned-0600.json> --request-id <new-uuid>
--idempotency-key <new-key>`, implementing `db.recoverRestore`. Its request is
`{dbType, database, container, rootPassword, confirmOffline: true,
originalRequestId, confirmClientsStopped: true}` (no input file). Recovery takes
the same database lock and validates the original request, immutable container
ID and snapshot hash before replacing anything. It does not import the submitted
dump again. Recovery itself has a transaction, idempotency and audit record;
repeating its key returns the original result. A terminal original is never
rolled back again. Completed artifacts are removed after durable terminal state;
unresolved artifacts remain for explicit recovery. This operation does not
provide online restore, automatic application maintenance or cross-database
atomicity. The existing `db.restore` raw import remains for compatibility and
for existing enclosing CMS transactions; clients requiring snapshot protection
must negotiate `db.restoreProtected` and must not fall back to raw import.

## Resource status and explicit content recovery

`operation resource-status --resource-operation <operation> --resource <resource> --request-id <id>`
selects only fixed operation scopes. Resource is the normalized remote root for CMS/archive
operations, domain for runtime migration, runtime ID for runtime config, `wp-stack` for
Meilisearch, `server` for Docker installation/start, or an opaque image identity for pulls.
It returns bounded transaction identity/status and `outcomeKnown`, never stored plugin
output or free-form errors. `recovery` contains safe availability/reason and optionally the
validated database container name. Missing status never implies success or permission to replay.
Lexical root aliases are normalized by clients; symlink aliases still require operator review.

`site recover-content --request-file <private-root-owned-json> --request-id <new-id>
--idempotency-key <key>` recovers exactly one checkpoint, never scans a server.
Document: `{"target":{"operation":"wordpress.clone","resource":"/var/www/stage",
"originalRequestId":"<uuid>","confirmOffline":true,"confirmClientsStopped":true},
"mariadbRootPasswords":{"<container>":"<secret>"}}`. The confirmations mean the site is
offline and every previous import, rollback and CMS database client has been stopped.
Supported original operations: site.importArchive, wordpress.clone, joomla.clone, drupal.clone,
wordpress.migrateImport and site.migrateRuntime. Recovery has its own persisted status
under `site-content-recovery/<original-id>`; resourceStatus uses operation site.recoverContent
and resource original request UUID. Same-key recovery replays its own original outcome.

The `contentRecoveryEvidence` feature permits clone/migrate plans to opt in with
`recoveryEvidence:true`. Database snapshots then record an immutable Docker container ID,
SHA-256 and a durable mutation boundary; SQL clients use the pinned container. Failures
retain the checkpoint instead of speculative automatic compensation. Explicit restore
refuses replaced containers, modified snapshots, live owners and legacy evidence, and
requires independent in-container completion proof. Loss of proof leaves the recovery
IN_PROGRESS. A later attempt requires fresh explicit confirmation that prior clients stopped.
A partial file rollback whose prior files cannot be proved remains manual. No automatic
rollback is provided for incremental WXR imports, WordPress updates, Meilisearch upgrades,
host package installation or image pulls: their status is inspectable, and retained artifacts
and live services require manual assessment.
`db restore-recovery-info --database <name> --original-request-id <uuid>`
implements the bounded, read-only `db.restoreRecoveryInfo` discovery operation.
It validates the original protected transaction and pending marker, a regular
retained snapshot and the current immutable container identity. Transaction
reads are limited to 1 MiB and marker reads to 16 KiB; SQL contents, snapshot
hashes, credentials, stored outcome messages and idempotency keys are omitted.
The response contains `{originalRequestId, database, dbType, container, active,
status, recoverable}`. Any held database mutation lock disables recovery, even
when held by a different recovery request. `recoverable` is only eligibility for
explicit recovery; it does not prove that an orphaned DB client has stopped.
Clients must still obtain offline/all-prior-clients-stopped confirmation and
`db.recoverRestore` rechecks identity and integrity under its mutation lock.

## `system.grantDockerAccess`

`system grant-docker-access --user NAME --request-id UUID [--idempotency-key KEY]` adds one local account to the `docker` group. A server whose SSH user is not root needs this after `system.installDocker`. Membership of `docker` equals root on the host, so the install never does it: the client asks the user and calls this operation on its own.

The account must be in `/etc/passwd` (`NOT_FOUND` otherwise) and the `docker` group in `/etc/group` (`DEPENDENCY_UNAVAILABLE` otherwise); neither is created. `root` and a member are success with `changed: false`. The only subprocess is `usermod -aG docker NAME`, and the group file is read again before success is reported (`SUBPROCESS_FAILED` when the account is still not a member). Sessions opened earlier keep their old groups, so the client reconnects. The result is `{user, changed, completedAtUnixSecs}`. One lock and an audit record in the `system-docker-access` scope; an interrupted request can be repeated, because adding a member twice changes nothing. To undo: `gpasswd -d NAME docker`.

## `system.installBasePackages`

`system install-base-packages` installs whichever of a fixed list of apt packages
the host lacks: `ca-certificates curl git cron python3 openssl bind9-dnsutils tar
gzip`. Nothing from the request is installed. The result is `{installed,
completedAtUnixSecs}`; `installed` is empty on a complete host.

## Build identity

`version` reports `build.gitCommit` and `build.buildNumber`, both set by whoever
builds the binary (`OPS_ENGINE_GIT_COMMIT`, `OPS_ENGINE_BUILD_NUMBER`). The
number is `git rev-list --count <commit>` for a commit on `main`, so a later
build has a higher one; `engineVersion` is for people and release names and is
raised by hand. A build that does not say is `null`: a client must treat its age
as unknown.

## `system.installNetdata`

`system install-netdata` installs the Netdata agent from Netdata's apt
repository (key compiled in), on the releases `system.installDocker` accepts.
`netdata.conf` with `bind to = localhost` is written first. A Netdata that is
already there is left alone (`changed: false`); a foreign `netdata.conf` without
one is refused. The result is `{changed, completedAtUnixSecs}`.
