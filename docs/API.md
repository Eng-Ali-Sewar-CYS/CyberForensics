# Local API

Base: http://127.0.0.1:8100. JSON bodies use application/json. POST login accepts username/password, sets an HttpOnly session cookie, returns csrf and role. All other POST requests require the cookie and X-CSRF-Token; GET requires cookie. All users share case metadata visibility.

| Method | Endpoint | Input/result |
|---|---|---|
| POST | /api/login | username, password |
| GET | /api/me | username, role, csrf |
| POST | /api/logout | {} |
| GET | /api/overview | Case counts, capacity, evidence and journal counts |
| GET | /api/cases | Case list |
| POST | /api/cases | reference, title, lead, description |
| GET | /api/cases/{id} | Case, manifest, journal, head |
| GET | /api/cases/{id}/report | JSON attachment, also byte integrity checks |
| POST | /api/cases/{id}/evidence | filename, base64, source, custodian, acquired_at (ISO with timezone), notes |
| POST | /api/cases/{id}/note | note |
| POST | /api/cases/{id}/status | status (open/review/closed), note |
| POST | /api/cases/{id}/verify | {} |
| POST | /api/evidence/{id}/transfer | to, note |
| POST | /api/evidence/{id}/verify | {} |
| POST | /api/evidence/{id}/download | note; octet-stream attachment |
| GET | /api/users | Admin only |
| POST | /api/users | Admin only; username, password, role |
| GET | /api/audit | Admin only |

Successful operations return 200. Invalid data returns 400, unauthenticated 401, denied 403, missing 404, conflict 409, body too large 413, wrong media type 415, login throttling 429.
