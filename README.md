# MJJ RECORDS website (Cloudflare edition)

* `index.html` is the whole website. Put it in the root of your GitHub repo (GitHub Pages, Vercel or Cloudflare Pages will serve it).
* `worker/` is the server: a Cloudflare Worker + D1 database + KV file storage. It is already live at
  `https://mjj-records-api.velocitytalks086.workers.dev`. That address is the `API` line near the top of the script in `index.html`.
* `migrate.html` copies your old Supabase data and files into Cloudflare (open it on your computer).
* Supabase is no longer used by the site. It is only read by `migrate.html`, once, if you want your old content.

## Files without a card
No R2 and no payment card needed. Uploads go to Workers KV (free plan: 1 GB total, files are stored in 20 MB pieces and
play with seeking). Every place that takes an upload also takes a pasted link (YouTube, Vimeo, Google Drive, Dropbox, any image address),
so big videos should be links and only small images need to be uploaded. If you ever add a card, create an R2 bucket and bind it as `MEDIA`;
the Worker then uses R2 automatically with no code change.

## Setup
1. Push these files to GitHub (repo root: `index.html`, `migrate.html`, `worker/`).
2. Open the site, press Enter the Universe and log in with your admin password.
3. Optional: open `migrate.html` to bring over old Supabase content.

Logins: the admin password and the mod code are Worker secrets (`ADMIN_PASSWORD`, `MOD_CODE`), never stored in the website file.
