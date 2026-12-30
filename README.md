# MJJ RECORDS website (Cloudflare edition)

* `index.html` is the whole website. Put it in the root of your GitHub repo (GitHub Pages, Vercel or Cloudflare Pages will serve it).
* `worker/` is the server: a Cloudflare Worker + D1 database + R2 file storage. It is already live at
  `https://mjj-records-api.velocitytalks086.workers.dev`. That address is the `API` line near the top of the script in `index.html`.
* `migrate.html` copies your old Supabase data and files into Cloudflare (open it on your computer).

## Why this fixes the bandwidth problem
Cloudflare R2 does not charge for downloads (no egress fees). Files are served from `/m/...` on the Worker with
one-year caching headers, and video seeking works (range requests). The free plan includes 10 GB of storage.

## One-time setup
1. Cloudflare dashboard > **R2 Object Storage** > switch it on (the free plan needs a card on file) > **Create bucket** called `mjj-media`.
2. Workers & Pages > `mjj-records-api` > Settings > Bindings > Add > **R2 bucket** > variable name `MEDIA`, bucket `mjj-media`.
3. Push these files to GitHub. Open the site, press Enter the Universe and log in.
4. Optional: open `migrate.html` to bring over old Supabase content.

Logins: the admin password and the mod code are Worker secrets (`ADMIN_PASSWORD`, `MOD_CODE`), never stored in the website file.
