# Melt

<img src="static/img/icon.png" width="80" alt="Melt icon">

Melt is a small, self-hosted service for publishing and sharing markdown documents, similar to [rentry](https://rentry.co).

It is the upload target of [Meltdown](https://meltdown.merkoba.com), which can publish conversations to it, but it also works on its own from the browser.

## Features

- Publish markdown with an optional title and get a short URL like `https://example.com/aB3x9Z4q`.
- Every document gets a random edit password, used to edit or delete it later.
- Passwords are remembered in the browser that created the document, so editing from that browser needs no typing.
- Rendered view with syntax highlighting, per-block copy buttons, a raw view, and a copy-all button.
- Meltdown extras: `<think>` blocks and collapsed "thoughts" code blocks get their own styling.
- Rendered HTML is sanitized with DOMPurify, so documents can't run scripts on viewers.
- Per-IP rate limiting on all write and password-checking endpoints.
- A single SQLite file as storage. No accounts, no build step.

## Running

Requires Python 3.10 or newer.

```sh
python3 -m venv venv
venv/bin/pip install -r requirements.txt
venv/bin/python app.py
```

Then open <http://localhost:8374>.

With Nix, `nix develop` creates and activates the virtualenv for you.

`app.py` runs Flask's development server. For production, use a WSGI server behind a reverse proxy, for example:

```sh
venv/bin/pip install gunicorn
venv/bin/gunicorn -w 2 -b 127.0.0.1:8374 app:app
```

The database tables are created automatically on startup.

## Configuration

Settings are read from environment variables:

| Variable | Default | Description |
| --- | --- | --- |
| `MELT_DATABASE` | `melt.db` next to `app.py` | Path of the SQLite database |
| `MELT_PORT` | `8374` | Port of the development server |
| `MELT_DEBUG` | off | Set to `1` to enable Flask debug mode. Never enable it on a public server |
| `MELT_PROXY_HOPS` | `1` | Number of reverse proxies in front of Melt whose `X-Forwarded-*` headers are trusted. Set it to `0` when Melt is exposed directly, otherwise clients can fake their IP and dodge the rate limit |

Limits (in `app.py`): content up to 500,000 characters, titles up to 200 characters, and 10 API requests per IP per minute.

## API

All endpoints take and return JSON. Errors come back as `{"error": "..."}` with a matching status code (`400`, `403`, `404`, `413`, or `429`).

### `POST /upload`

Create a document.

```json
{"title": "Optional title", "content": "# Markdown"}
```

Returns:

```json
{"id": "aB3x9Z4q", "url": "https://example.com/aB3x9Z4q", "password": "k2J8sP0qLm4x"}
```

The password is only shown once. Melt stores just a hash of it.

### `POST /api/get_document`

Return the title and content of a document, given `id` and `password`.

### `POST /api/edit`

Replace a document, given `id`, `password`, `title`, and `content`. Returns `{"success": true, "url": "..."}`.

### `POST /api/delete`

Delete a document, given `id` and `password`. Returns `{"success": true}`.

### Example

```sh
curl -X POST http://localhost:8374/upload \
  -H "Content-Type: application/json" \
  -d '{"title": "Hello", "content": "Some **markdown**"}'
```

## Upgrading from older versions

Older versions stored edit passwords in plaintext. They keep working: the first time a document's password is used successfully, it's replaced by a hash. Once that happens, rolling back to an older version breaks editing for that document.

## License

Melt is free software, released under the [GNU General Public License v3.0](LICENSE).
