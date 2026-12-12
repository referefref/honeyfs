"""Role-specific files for Linux hosts: services, data directories, configs and lures."""
from __future__ import annotations

import base64

from honeyfs import lures as L
from honeyfs.data import APP_NOUNS
from honeyfs.render.common import Ctx, stable_size
from honeyfs.timeline import DAY


def _deb(p) -> bool:
    return p.flavour == "debian"


def render(ctx: Ctx, profile: dict) -> None:
    p = ctx.p
    v = profile.get("versions", {})
    p.extra["php"] = v.get("php", "8.1")
    p.extra["pg_version"] = v.get("postgresql", "15")
    p.extra.setdefault("app", ctx.rng.child("app").pick(APP_NOUNS))
    p.extra.setdefault("packages", [])
    fn = {"web-server": web, "database-server": database, "file-server": fileserver, "dev-workstation": devbox,
          "mail-server": mail, "ci-server": ci}.get(p.role)
    if fn:
        fn(ctx, v)
    if p.stack.get("docker"):
        docker(ctx, v)
    backup_script(ctx)


def svc_unit(ctx: Ctx, name: str, desc: str, exec_start: str, user: str = "root", workdir: str = "") -> None:
    if ctx.p.flavour == "alpine":
        ctx.file(f"/etc/init.d/{name}", f"#!/sbin/openrc-run\n\nname=\"{name}\"\ndescription=\"{desc}\"\ncommand=\"{exec_start.split()[0]}\"\ncommand_args=\"{' '.join(exec_start.split()[1:])}\"\ncommand_user=\"{user}\"\ncommand_background=true\npidfile=\"/run/{name}.pid\"\n", 0o755)
        ctx.link(f"/etc/runlevels/default/{name}", f"/etc/init.d/{name}")
        return
    unit = (f"[Unit]\nDescription={desc}\nAfter=network.target\n\n[Service]\nType=simple\nUser={user}\n"
            + (f"WorkingDirectory={workdir}\n" if workdir else "") + f"ExecStart={exec_start}\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n")
    ctx.file(f"/etc/systemd/system/{name}.service", unit)
    ctx.link(f"/etc/systemd/system/multi-user.target.wants/{name}.service", f"/etc/systemd/system/{name}.service")


# -- web ---------------------------------------------------------------------
def web(ctx: Ctx, v: dict) -> None:
    p, r, st = ctx.p, ctx.rng.child("web"), ctx.p.stack
    app = p.extra["app"]
    site = f"{app}.{p.domain}"
    p.extra["site"] = site
    www_user = "www-data" if _deb(p) else ("nginx" if st["web"] == "nginx" else "apache")
    if p.flavour == "alpine":
        www_user = "nginx" if st["web"] == "nginx" else "apache"
    root = f"/var/www/{app}" if st["app"] in ("wordpress", "laravel", "intranet") else f"/srv/{app}"
    docroot = root + ("/public" if st["app"] == "laravel" else "")
    upstream = ""
    if st["app"] == "django":
        upstream = f"unix:/run/{app}.sock"
    elif st["app"] == "node":
        upstream = "127.0.0.1:3000"
    if st["web"] == "nginx":
        p.extra["packages"].append(("nginx", v.get("nginx", "1.22") + ("-1ubuntu1" if _deb(p) else "")))
        if p.flavour == "alpine":
            conf_dir, enabled = "/etc/nginx/http.d", None
        elif _deb(p):
            conf_dir, enabled = "/etc/nginx/sites-available", "/etc/nginx/sites-enabled"
        else:
            conf_dir, enabled = "/etc/nginx/conf.d", None
        ctx.stock("/etc/nginx/nginx.conf", NGINX_CONF.format(user=www_user, workers="auto",
                  include="include /etc/nginx/sites-enabled/*;" if enabled else f"include {conf_dir}/*.conf;"))
        ctx.stock("/etc/nginx/mime.types", "types {\n    text/html                                        html htm shtml;\n    text/css                                         css;\n    application/javascript                           js;\n    image/png                                        png;\n}\n")
        php_sock = f"/run/php/php{p.extra['php']}-fpm.sock" if _deb(p) else "/run/php-fpm/www.sock"
        loc = (f"    location ~ \\.php$ {{\n        include snippets/fastcgi-php.conf;\n        fastcgi_pass unix:{php_sock};\n    }}\n" if st.get("php") else
               f"    location / {{\n        proxy_pass http://{upstream};\n        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n        proxy_set_header X-Forwarded-Proto $scheme;\n    }}\n" if upstream else "")
        tls = ""
        if st.get("certbot"):
            tls = (f"    listen 443 ssl; # managed by Certbot\n    ssl_certificate /etc/letsencrypt/live/{site}/fullchain.pem; # managed by Certbot\n"
                   f"    ssl_certificate_key /etc/letsencrypt/live/{site}/privkey.pem; # managed by Certbot\n    include /etc/letsencrypt/options-ssl-nginx.conf; # managed by Certbot\n")
        conf = (f"server {{\n    listen 80;\n    server_name {site} www.{site};\n    root {docroot};\n    index index.php index.html;\n\n"
                f"    access_log /var/log/nginx/{app}.access.log;\n    error_log /var/log/nginx/{app}.error.log;\n\n"
                + (f"    location / {{\n        try_files $uri $uri/ /index.php?$args;\n    }}\n\n" if st.get("php") else "")
                + loc + tls + "}\n")
        name = f"{app}" + ("" if enabled else ".conf")
        ctx.file(f"{conf_dir}/{name}", conf)
        if enabled:
            ctx.link(f"{enabled}/{app}", f"{conf_dir}/{app}")
        logdir = "/var/log/nginx"
    else:
        p.extra["packages"].append(("apache2" if _deb(p) else "httpd", v.get("apache2", "2.4")))
        if _deb(p):
            ctx.stock("/etc/apache2/apache2.conf", APACHE_CONF)
            ctx.file(f"/etc/apache2/sites-available/{app}.conf",
                     f"<VirtualHost *:80>\n\tServerName {site}\n\tServerAdmin webmaster@{p.domain}\n\tDocumentRoot {docroot}\n\n"
                     f"\t<Directory {docroot}>\n\t\tAllowOverride All\n\t\tRequire all granted\n\t</Directory>\n\n"
                     + (f"\tProxyPass / http://{upstream}/\n\tProxyPassReverse / http://{upstream}/\n" if upstream and not upstream.startswith("unix") else "")
                     + f"\tErrorLog ${{APACHE_LOG_DIR}}/{app}_error.log\n\tCustomLog ${{APACHE_LOG_DIR}}/{app}_access.log combined\n</VirtualHost>\n")
            ctx.link(f"/etc/apache2/sites-enabled/{app}.conf", f"../sites-available/{app}.conf")
            logdir = "/var/log/apache2"
        else:
            ctx.stock("/etc/httpd/conf/httpd.conf", APACHE_CONF.replace("${APACHE_LOG_DIR}", "logs"))
            ctx.file(f"/etc/httpd/conf.d/{app}.conf", f"<VirtualHost *:80>\n    ServerName {site}\n    DocumentRoot {docroot}\n    ErrorLog logs/{app}_error_log\n    CustomLog logs/{app}_access_log combined\n</VirtualHost>\n")
            logdir = "/var/log/httpd"
    p.extra["web_logdir"] = logdir
    ctx.dir(logdir, 0o755 if not _deb(p) else 0o755, "root", "adm" if _deb(p) and p.group("adm") else "root")
    if st.get("certbot") and p.flavour != "alpine":
        ctx.dir(f"/etc/letsencrypt/live/{site}", 0o700)
        for f in ["cert", "chain", "fullchain", "privkey"]:
            ctx.link(f"/etc/letsencrypt/live/{site}/{f}.pem", f"../../archive/{site}/{f}1.pem")
        ctx.file(f"/etc/letsencrypt/renewal/{site}.conf", f"# renew_before_expiry = 30 days\nversion = 1.21.0\narchive_dir = /etc/letsencrypt/archive/{site}\ncert = /etc/letsencrypt/live/{site}/cert.pem\nprivkey = /etc/letsencrypt/live/{site}/privkey.pem\nchain = /etc/letsencrypt/live/{site}/chain.pem\nfullchain = /etc/letsencrypt/live/{site}/fullchain.pem\n\n# Options used in the renewal process\n[renewalparams]\naccount = {r.hexstr(32)}\nauthenticator = nginx\ninstaller = nginx\nserver = https://acme-v02.api.letsencrypt.org/directory\nkey_type = ecdsa\n")
        ctx.file("/etc/cron.d/certbot", "# /etc/cron.d/certbot: crontab entries for the certbot package\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n0 */12 * * * root test -x /usr/bin/certbot -a \\! -d /run/systemd/system && perl -e 'sleep int(rand(43200))' && certbot -q renew\n", category="stock")
    # application -------------------------------------------------------
    owner = p.admin().name
    db = p.peer_or_any("db")
    dbpw = ctx.lures.password(p)
    dbname = f"{app}_{r.pick(['prod', 'live', 'db', 'production'])}"
    dbuser = f"{app}_{r.pick(['app', 'user', 'rw', 'web'])}"
    ctx.dir(root, 0o755, www_user if st["app"] in ("wordpress",) else owner, www_user)
    if st["app"] == "wordpress":
        salts = "\n".join(f"define( '{k}', '{L.wp_salt(r)}' );" for k in ["AUTH_KEY", "SECURE_AUTH_KEY", "LOGGED_IN_KEY", "NONCE_KEY", "AUTH_SALT", "SECURE_AUTH_SALT", "LOGGED_IN_SALT", "NONCE_SALT"])
        wp = (f"<?php\n/**\n * The base configuration for WordPress\n *\n * @package WordPress\n */\n\n// ** Database settings ** //\n"
              f"define( 'DB_NAME', '{dbname}' );\ndefine( 'DB_USER', '{dbuser}' );\ndefine( 'DB_PASSWORD', '{dbpw}' );\ndefine( 'DB_HOST', '{db.fqdn}' );\n"
              f"define( 'DB_CHARSET', 'utf8mb4' );\ndefine( 'DB_COLLATE', '' );\n\n{salts}\n\n$table_prefix = 'wp_';\n\ndefine( 'WP_DEBUG', false );\n"
              f"define( 'WP_HOME', 'https://{site}' );\ndefine( 'WP_SITEURL', 'https://{site}' );\n\nif ( ! defined( 'ABSPATH' ) ) {{\n\tdefine( 'ABSPATH', __DIR__ . '/' );\n}}\n\nrequire_once ABSPATH . 'wp-settings.php';\n")
        ctx.lure(f"{root}/wp-config.php", wp, "wordpress-db", {"db_host": db.fqdn, "db_user": dbuser, "db_password": dbpw, "db_name": dbname},
                 mode=0o640, user=www_user, group=www_user)
        ctx.file(f"{root}/index.php", "<?php\n/**\n * Front to the WordPress application. This file doesn't do anything, but loads\n * wp-blog-header.php which does and tells WordPress to load the theme.\n *\n * @package WordPress\n */\n\n/**\n * Tells WordPress to load the WordPress theme and output it.\n *\n * @var bool\n */\ndefine( 'WP_USE_THEMES', true );\n\n/** Loads the WordPress Environment and Template */\nrequire __DIR__ . '/wp-blog-header.php';\n", user=www_user, group=www_user, category="stock")
        for d in ["wp-admin", "wp-includes", "wp-content/plugins", "wp-content/themes", "wp-content/upgrade"]:
            ctx.dir(f"{root}/{d}", 0o755, www_user, www_user)
        z = p.zone
        for months in range(r.randint(3, 9)):
            ts = p.now - months * 30 * DAY - r.randint(0, 20) * DAY
            if ts < p.install_ts:
                break
            ym = z.local(ts).strftime("%Y/%m")
            for i in range(r.randint(1, 4)):
                nm = r.pick(["IMG_", "team-", "office-", "banner-", "event-"]) + str(r.randint(1000, 9999))
                ctx.stub(f"{root}/wp-content/uploads/{ym}/{nm}.jpg", r.randint(80000, 2400000), 0o644, "jpeg", www_user, www_user, ts + i * 61, "user")
    elif st["app"] == "laravel":
        key = L.laravel_key(r)
        ak, sk, can = ctx.lures.aws("laravel-env")
        env = (f"APP_NAME={app.capitalize()}\nAPP_ENV=production\nAPP_KEY={key}\nAPP_DEBUG=false\nAPP_URL=https://{site}\n\n"
               f"LOG_CHANNEL=stack\nLOG_LEVEL=error\n\nDB_CONNECTION=mysql\nDB_HOST={db.fqdn}\nDB_PORT=3306\nDB_DATABASE={dbname}\nDB_USERNAME={dbuser}\nDB_PASSWORD={dbpw}\n\n"
               f"MAIL_MAILER=smtp\nMAIL_HOST={p.peer_or_any('mail').fqdn}\nMAIL_PORT=587\nMAIL_USERNAME=noreply@{p.domain}\nMAIL_PASSWORD={ctx.lures.password(p)}\nMAIL_FROM_ADDRESS=noreply@{p.domain}\n\n"
               f"AWS_ACCESS_KEY_ID={ak}\nAWS_SECRET_ACCESS_KEY={sk}\nAWS_DEFAULT_REGION={r.pick(['eu-west-2', 'us-east-1', 'ap-southeast-2', 'eu-west-1'])}\nAWS_BUCKET={app}-{p.org_short}-uploads\n")
        ctx.lure(f"{root}/.env", env, "laravel-env", {"app_key": key, "db_password": dbpw, "aws_access_key_id": ak, "aws_secret_access_key": sk},
                 canary=can, mode=0o640, user=owner, group=www_user)
        ctx.file(f"{root}/artisan", "#!/usr/bin/env php\n<?php\n\ndefine('LARAVEL_START', microtime(true));\n\nrequire __DIR__.'/vendor/autoload.php';\n\n$status = (require_once __DIR__.'/bootstrap/app.php')\n    ->handleCommand(new Symfony\\Component\\Console\\Input\\ArgvInput);\n\nexit($status);\n", 0o755, owner, www_user, category="stock")
        ctx.file(f"{root}/composer.json", f'{{\n    "name": "{p.org_short}/{app}",\n    "type": "project",\n    "require": {{\n        "php": "^8.1",\n        "laravel/framework": "^10.10",\n        "guzzlehttp/guzzle": "^7.2"\n    }}\n}}\n', user=owner, group=www_user)
        ctx.file(f"{root}/routes/web.php", "<?php\n\nuse Illuminate\\Support\\Facades\\Route;\n\nRoute::get('/', function () {\n    return view('welcome');\n});\n\nRoute::middleware('auth')->group(function () {\n    Route::get('/dashboard', [DashboardController::class, 'index'])->name('dashboard');\n});\n", user=owner, group=www_user)
        ctx.file(f"{root}/public/index.php", "<?php\n\nuse Illuminate\\Http\\Request;\n\ndefine('LARAVEL_START', microtime(true));\n\nrequire __DIR__.'/../vendor/autoload.php';\n", user=owner, group=www_user, category="stock")
        log = "".join(f"[{p.zone.local(ctx.clock.recent(20 * DAY)):%Y-%m-%d %H:%M:%S}] production.ERROR: SQLSTATE[HY000] [2002] Connection timed out (Connection: mysql, SQL: select * from `sessions` where `id` = {r.chars(40)} limit 1)\n" for _ in range(r.randint(2, 6)))
        ctx.file(f"{root}/storage/logs/laravel.log", log, 0o664, www_user, www_user, ctx.clock.recent(DAY), "log")
    elif st["app"] == "django":
        secret = L.django_secret(r)
        settings = (f'"""\nDjango settings for {app} project.\n"""\nfrom pathlib import Path\n\nBASE_DIR = Path(__file__).resolve().parent.parent\n\n'
                    f"SECRET_KEY = '{secret}'\n\nDEBUG = False\n\nALLOWED_HOSTS = ['{site}', '{p.fqdn}', '{p.ip}']\n\n"
                    f"DATABASES = {{\n    'default': {{\n        'ENGINE': 'django.db.backends.postgresql',\n        'NAME': '{dbname}',\n        'USER': '{dbuser}',\n"
                    f"        'PASSWORD': '{dbpw}',\n        'HOST': '{db.fqdn}',\n        'PORT': '5432',\n    }}\n}}\n\nEMAIL_HOST = '{p.peer_or_any('mail').fqdn}'\nTIME_ZONE = '{p.timezone}'\nSTATIC_ROOT = BASE_DIR / 'static'\n")
        ctx.lure(f"{root}/{app}/settings.py", settings, "django-settings", {"secret_key": secret, "db_password": dbpw}, mode=0o640, user=owner, group=www_user)
        ctx.file(f"{root}/manage.py", f"#!/usr/bin/env python\nimport os\nimport sys\n\nif __name__ == '__main__':\n    os.environ.setdefault('DJANGO_SETTINGS_MODULE', '{app}.settings')\n    from django.core.management import execute_from_command_line\n    execute_from_command_line(sys.argv)\n", 0o755, owner, category="stock")
        ctx.file(f"{root}/requirements.txt", "Django==4.2.16\ngunicorn==22.0.0\npsycopg2-binary==2.9.9\nrequests==2.32.3\ncelery==5.3.6\nredis==5.0.8\n", user=owner)
        svc_unit(ctx, app, f"{app} gunicorn daemon", f"{root}/venv/bin/gunicorn --workers 3 --bind unix:/run/{app}.sock {app}.wsgi:application", owner, root)
    elif st["app"] == "node":
        ak, sk, can = ctx.lures.aws("node-env")
        jwt = L.jwt_like(r, "service")
        env = f"NODE_ENV=production\nPORT=3000\nDATABASE_URL=postgres://{dbuser}:{dbpw}@{db.fqdn}:5432/{dbname}\nJWT_SECRET={r.chars(48)}\nINTERNAL_API_TOKEN={jwt}\nAWS_ACCESS_KEY_ID={ak}\nAWS_SECRET_ACCESS_KEY={sk}\n"
        ctx.lure(f"{root}/.env", env, "node-env", {"database_url": f"postgres://{dbuser}:{dbpw}@{db.fqdn}:5432/{dbname}", "aws_access_key_id": ak, "aws_secret_access_key": sk},
                 canary=can, mode=0o600, user=owner)
        ctx.file(f"{root}/package.json", f'{{\n  "name": "{app}",\n  "version": "1.{r.randint(2, 14)}.{r.randint(0, 9)}",\n  "private": true,\n  "main": "server.js",\n  "scripts": {{\n    "start": "node server.js",\n    "test": "jest"\n  }},\n  "dependencies": {{\n    "express": "^4.19.2",\n    "pg": "^8.11.5",\n    "dotenv": "^16.4.5",\n    "jsonwebtoken": "^9.0.2"\n  }}\n}}\n', user=owner)
        ctx.file(f"{root}/server.js", f"require('dotenv').config();\nconst express = require('express');\nconst {{ Pool }} = require('pg');\n\nconst app = express();\nconst pool = new Pool({{ connectionString: process.env.DATABASE_URL }});\n\napp.get('/health', (req, res) => res.json({{ ok: true }}));\n\napp.get('/api/{app}', async (req, res) => {{\n  const {{ rows }} = await pool.query('SELECT id, name, updated_at FROM {app} ORDER BY updated_at DESC LIMIT 50');\n  res.json(rows);\n}});\n\napp.listen(process.env.PORT || 3000);\n", user=owner)
        svc_unit(ctx, app, f"{app} API", f"/usr/bin/node {root}/server.js", owner, root)
    else:
        ctx.file(f"{root}/index.php", f"<?php\nrequire_once __DIR__ . '/config.php';\nsession_start();\nif (empty($_SESSION['user'])) {{\n    header('Location: /login.php');\n    exit;\n}}\ninclude 'templates/header.php';\n?>\n<h1>{p.org} intranet</h1>\n", user=owner, group=www_user)
        cfg = f"<?php\n$db_host = '{db.fqdn}';\n$db_name = '{dbname}';\n$db_user = '{dbuser}';\n$db_pass = '{dbpw}';\n$ldap_server = 'ldap://{p.peer_or_any('dc').fqdn}';\n"
        ctx.lure(f"{root}/config.php", cfg, "php-config", {"db_password": dbpw, "db_user": dbuser}, mode=0o640, user=owner, group=www_user)
    if st.get("php") and p.flavour != "alpine":
        p.extra["packages"].append((f"php{p.extra['php']}-fpm" if _deb(p) else "php-fpm", p.extra["php"]))
        ctx.stock(f"/etc/php/{p.extra['php']}/fpm/pool.d/www.conf" if _deb(p) else "/etc/php-fpm.d/www.conf",
                  f"[www]\nuser = {www_user}\ngroup = {www_user}\nlisten = {'/run/php/php' + p.extra['php'] + '-fpm.sock' if _deb(p) else '/run/php-fpm/www.sock'}\npm = dynamic\npm.max_children = 5\npm.start_servers = 2\npm.min_spare_servers = 1\npm.max_spare_servers = 3\n")


# -- database ----------------------------------------------------------------
def database(ctx: Ctx, v: dict) -> None:
    p, r, st = ctx.p, ctx.rng.child("db"), ctx.p.stack
    app = p.extra["app"]
    dbs = [f"{app}_prod", f"{r.pick(['crm', 'hr', 'finance', 'reporting', 'inventory'])}", "metabase"][: r.randint(2, 3)]
    p.extra["databases"] = dbs
    pw = ctx.lures.password(p)
    admin = p.admin()
    if st["db"] == "postgresql":
        pv = p.extra["pg_version"]
        p.extra["packages"].append((f"postgresql-{pv}", f"{pv}.{r.randint(8, 13)}-1"))
        if _deb(p):
            conf, data = f"/etc/postgresql/{pv}/main", f"/var/lib/postgresql/{pv}/main"
            log = f"/var/log/postgresql/postgresql-{pv}-main.log"
        elif p.flavour == "rhel":
            conf = data = "/var/lib/pgsql/data"
            log = f"/var/lib/pgsql/data/log/postgresql-{p.zone.local(p.now):%a}.log"
        else:
            conf = data = f"/var/lib/postgresql/{pv}/data"
            log = "/var/log/postgresql/postgresql.log"
        ctx.dir(data, 0o700, "postgres", "postgres")
        listen = f"'localhost,{p.ip}'"
        ctx.file(f"{conf}/postgresql.conf", PG_CONF.format(listen=listen, data=data, tz=p.timezone, pv=pv), 0o644, "postgres", "postgres")
        nets = "".join(f"host    all             all             {h.ip}/32            scram-sha-256\n" for h in p.peers if h.key in ("web", "app", "backup", "jump"))
        ctx.file(f"{conf}/pg_hba.conf", PG_HBA + nets, 0o640, "postgres", "postgres")
        ctx.file(f"{data}/PG_VERSION", pv + "\n", 0o600, "postgres", "postgres", p.install_ts + 3600, "system")
        for i, d in enumerate(["1", "4", "5"] + [str(16384 + i * 7) for i in range(len(dbs))]):
            ctx.dir(f"{data}/base/{d}", 0o700, "postgres", "postgres")
            for f in range(r.randint(3, 8)):
                ctx.stub(f"{data}/base/{d}/{r.randint(1200, 26000)}", 8192 * r.randint(1, 4000), 0o600, "zero", "postgres", "postgres", ctx.clock.recent(30 * DAY), "runtime")
        ctx.stub(f"{data}/global/pg_control", 8192, 0o600, "zero", "postgres", "postgres", ctx.clock.recent(3600), "runtime")
        for i in range(r.randint(2, 5)):
            ctx.stub(f"{data}/pg_wal/0000000100000{r.randint(1, 9)}{r.hexstr(2).upper()}000000{r.hexstr(2).upper()}", 16777216, 0o600, "zero", "postgres", "postgres", ctx.clock.recent(2 * DAY), "runtime")
        lines = []
        z = p.zone
        for _ in range(ctx.size["log_lines"] // 4):
            ts = ctx.clock.recent(6 * DAY)
            lines.append((ts, r.pick([f"LOG:  checkpoint starting: time", f"LOG:  checkpoint complete: wrote {r.randint(3, 900)} buffers ({r.uniform(0, 5):.1f}%); 0 WAL file(s) added, 0 removed, 0 recycled; write={r.uniform(0, 90):.3f} s, sync=0.0{r.randint(10, 99)} s, total={r.uniform(0, 90):.3f} s",
                                      f"FATAL:  password authentication failed for user \"{r.pick(['postgres', 'admin', app])}\"", f"LOG:  automatic vacuum of table \"{dbs[0]}.public.sessions\": index scans: 1"])))
        lines.sort()
        ctx.file(log, "".join(f"{z.local(ts):%Y-%m-%d %H:%M:%S.%f}"[:23] + f" {z.abbrev(ts)} [{r.randint(1000, 90000)}] {m}\n" for ts, m in lines), 0o640, "postgres", "adm" if _deb(p) and p.group("adm") else "postgres", ctx.clock.recent(1800), "log")
        home = p.user("postgres").home
        hist = "\n".join(r.sample([f"\\l", f"\\c {dbs[0]}", "\\dt", "SELECT count(*) FROM users;", f"ALTER USER {app}_app WITH PASSWORD '{pw}';",
                                   "SELECT pg_size_pretty(pg_database_size(current_database()));", "\\du", "VACUUM ANALYZE;",
                                   f"CREATE DATABASE {dbs[-1]} OWNER {app}_app;", "SELECT * FROM pg_stat_activity;"], 7)) + "\n"
        ctx.lure(f"{home}/.psql_history", hist, "psql-history", {"password": pw}, mode=0o600, user="postgres")
        pgpass = "".join(f"{h}:5432:{d}:{app}_app:{pw}\n" for h, d in [("localhost", dbs[0]), (p.fqdn, "*")])
        ctx.lure(f"/home/{admin.name}/.pgpass", pgpass, "pgpass", {"user": f"{app}_app", "password": pw}, mode=0o600, user=admin.name)
        p.extra["db_port"] = 5432
    else:
        mf = st.get("mysql_flavour", "mysql")
        p.extra["packages"].append((f"{mf}-server", v.get("mariadb" if mf == "mariadb" else "mysql", "8.0")))
        data = "/var/lib/mysql"
        ctx.dir(data, 0o700 if mf == "mysql" else 0o755, "mysql", "mysql")
        for f, size in [("ibdata1", 12582912 * r.randint(1, 8)), ("ib_logfile0", 50331648), ("ibtmp1", 12582912), ("mysql.ibd", 25165824 + r.randint(0, 9) * 1048576)]:
            ctx.stub(f"{data}/{f}", size, 0o640, "zero", "mysql", "mysql", ctx.clock.recent(DAY), "runtime")
        for d in dbs + ["mysql", "performance_schema", "sys"]:
            ctx.dir(f"{data}/{d}", 0o750, "mysql", "mysql")
            for t in r.sample(["users", "sessions", "orders", "invoices", "customers", "audit_log", "settings", "products", "employees"], r.randint(3, 6)):
                ctx.stub(f"{data}/{d}/{t}.ibd", 16384 * r.randint(7, 9000), 0o640, "zero", "mysql", "mysql", ctx.clock.recent(20 * DAY), "runtime")
        if _deb(p):
            cdir = "/etc/mysql/mariadb.conf.d" if mf == "mariadb" else "/etc/mysql/mysql.conf.d"
            cname = "50-server.cnf" if mf == "mariadb" else "mysqld.cnf"
            ctx.file(f"{cdir}/{cname}", f"[mysqld]\nuser            = mysql\npid-file        = /run/mysqld/mysqld.pid\nsocket          = /run/mysqld/mysqld.sock\nport            = 3306\ndatadir         = /var/lib/mysql\nbind-address            = {p.ip}\nmax_connections        = {r.pick([151, 200, 300, 500])}\ninnodb_buffer_pool_size = {max(1, p.mem_kb // 1048576 // 2)}G\nlog_error = /var/log/mysql/error.log\nslow_query_log = 1\nlong_query_time = 2\n")
            ctx.stock("/etc/mysql/my.cnf", "#\n# The MySQL database server configuration file.\n#\n!includedir /etc/mysql/conf.d/\n!includedir " + cdir + "/\n")
            if mf == "mysql":
                dpw = r.chars(16)
                ctx.lure("/etc/mysql/debian.cnf", f"# Automatically generated for Debian scripts. DO NOT TOUCH!\n[client]\nhost     = localhost\nuser     = debian-sys-maint\npassword = {dpw}\nsocket   = /var/run/mysqld/mysqld.sock\n[mysql_upgrade]\nhost     = localhost\nuser     = debian-sys-maint\npassword = {dpw}\nsocket   = /var/run/mysqld/mysqld.sock\n",
                         "mysql-debian-sys-maint", {"user": "debian-sys-maint", "password": dpw}, mode=0o600, mtime=p.install_ts + 1800)
            log = "/var/log/mysql/error.log"
        else:
            ctx.file("/etc/my.cnf.d/server.cnf" if p.flavour == "rhel" else "/etc/my.cnf.d/mariadb-server.cnf", f"[mysqld]\ndatadir=/var/lib/mysql\nsocket=/var/lib/mysql/mysql.sock\nbind-address={p.ip}\nlog-error=/var/log/mariadb/mariadb.log\n")
            log = "/var/log/mariadb/mariadb.log" if p.flavour == "rhel" else "/var/log/mysql/error.log"
        z = p.zone
        lines = sorted(ctx.clock.recent(8 * DAY) for _ in range(ctx.size["log_lines"] // 6))
        ctx.file(log, "".join(f"{z.local(ts):%Y-%m-%d %H:%M:%S} {r.randint(10, 9000)} [Warning] Access denied for user '{r.pick(['root', 'admin', app])}'@'{r.pick([h.ip for h in p.peers] or [p.gateway])}' (using password: YES)\n" for ts in lines), 0o640, "mysql", "adm" if p.group("adm") else "mysql", ctx.clock.recent(3600), "log")
        mycnf = f"[client]\nuser=root\npassword={pw}\nhost=localhost\n"
        ctx.lure(f"/home/{admin.name}/.my.cnf", mycnf, "my-cnf", {"user": "root", "password": pw}, mode=0o600, user=admin.name)
        ctx.lure(f"/home/{admin.name}/.mysql_history", "\n".join(["show databases;", f"use {dbs[0]};", "show tables;", f"CREATE USER '{app}_app'@'%' IDENTIFIED BY '{pw}';", f"GRANT ALL PRIVILEGES ON {dbs[0]}.* TO '{app}_app'@'%';", "flush privileges;", "select count(*) from users;"]) + "\n",
                 "mysql-history", {"password": pw}, mode=0o600, user=admin.name)
        p.extra["db_port"] = 3306
    ctx.dir("/var/backups/db", 0o750)
    for i in range(r.randint(3, 7)):
        ts = ctx.clock.rotation(i + 1, 2, r.randint(10, 40))
        d = p.zone.local(ts)
        ctx.stub(f"/var/backups/db/{dbs[0]}-{d:%Y%m%d}.sql.gz", r.randint(30, 900) * 1048576, 0o640, "gzip", mtime=ts, category="runtime")


# -- file server -------------------------------------------------------------
def fileserver(ctx: Ctx, v: dict) -> None:
    p, r = ctx.p, ctx.rng.child("fs")
    p.extra["packages"].append(("samba", v.get("samba", "4.17")))
    shares = ["Finance", "HR", "IT", "Projects", "Public", "Scans"]
    base = r.pick(["/srv/samba", "/srv/shares", "/data/shares", "/export"])
    p.extra["share_base"] = base
    conf = (f"[global]\n   workgroup = {p.org_short.upper()}\n   server string = {p.hostname} file server\n   netbios name = {p.hostname.upper()[:15]}\n"
            f"   security = user\n   map to guest = bad user\n   log file = /var/log/samba/log.%m\n   max log size = 1000\n   logging = file\n"
            f"   server role = standalone server\n   obey pam restrictions = yes\n   unix password sync = yes\n\n")
    for s in shares:
        grp = s.lower()
        conf += f"[{s}]\n   path = {base}/{s}\n   browseable = yes\n   read only = no\n" + ("   guest ok = yes\n" if s in ("Public", "Scans") else f"   valid users = @{grp} @{p.org_short}-admins\n") + "   create mask = 0660\n   directory mask = 0770\n\n"
    ctx.file("/etc/samba/smb.conf", conf)
    for s in shares:
        ctx.dir(f"{base}/{s}", 0o2770 if s not in ("Public", "Scans") else 0o2777)
    p.extra["share_dirs"] = {s: f"{base}/{s}" for s in shares}
    lines = []
    for _ in range(ctx.size["log_lines"] // 5):
        ts = ctx.clock.recent(5 * DAY)
        u = r.pick(p.world.employees)
        lines.append((ts, f"[{p.zone.local(ts):%Y/%m/%d %H:%M:%S}.{r.randint(100000, 999999)},  2] ../../source3/smbd/service.c:1129(make_connection_snum)\n  {r.pick([h.name for h in p.peers] or ['ws'])} ({r.pick([h.ip for h in p.peers] or [p.gateway])}) connect to service {r.pick(shares)} initially as user {u.username} (uid={r.randint(1001, 1060)}, gid={r.randint(1001, 1060)}) (pid {r.randint(2000, 90000)})\n"))
    lines.sort()
    ctx.file("/var/log/samba/log.smbd", "".join(l for _, l in lines), 0o644, mtime=ctx.clock.recent(600), category="log")
    if p.stack.get("nfs"):
        ctx.file("/etc/exports", f"# /etc/exports: the access control list for filesystems which may be exported\n#\t\tto NFS clients.  See exports(5).\n#\n{base}/Projects\t{p.network}(rw,sync,no_subtree_check)\n{base}/Public\t{p.network}(ro,sync,no_subtree_check)\n")


# -- dev workstation -------------------------------------------------------------
def devbox(ctx: Ctx, v: dict) -> None:
    p = ctx.p
    for lang in p.stack.get("languages", []):
        p.extra["packages"].append({"python": ("python3-venv", v.get("python", "3")), "node": ("nodejs", "20.17.0"),
                                    "go": ("golang-go", "1.22"), "java": ("openjdk-17-jdk", "17.0.12")}[lang])


# -- mail ----------------------------------------------------------------------
def mail(ctx: Ctx, v: dict) -> None:
    p, r = ctx.p, ctx.rng.child("mail")
    p.extra["packages"] += [("postfix", v.get("postfix", "3.7")), ("dovecot-imapd" if _deb(p) else "dovecot", v.get("dovecot", "2.3"))]
    relay = r.pick([f"[smtp.office365.com]:587", f"[{p.peer_or_any('mail').fqdn}]:25", "[email-smtp.eu-west-2.amazonaws.com]:587", ""])
    main = (f"# See /usr/share/postfix/main.cf.dist for a commented, more complete version\n\nsmtpd_banner = $myhostname ESMTP $mail_name\nbiff = no\nappend_dot_mydomain = no\nreadme_directory = no\ncompatibility_level = 3.6\n\n"
            f"smtpd_tls_cert_file=/etc/ssl/certs/ssl-cert-snakeoil.pem\nsmtpd_tls_key_file=/etc/ssl/private/ssl-cert-snakeoil.key\nsmtpd_tls_security_level=may\n\n"
            f"myhostname = {p.fqdn}\nmydomain = {p.domain}\nmyorigin = $mydomain\nalias_maps = hash:/etc/aliases\nalias_database = hash:/etc/aliases\n"
            f"mydestination = $myhostname, {p.domain}, localhost.{p.internal_domain}, localhost\nrelayhost = {relay}\n"
            f"mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128 {p.network}\nmailbox_size_limit = 0\nrecipient_delimiter = +\ninet_interfaces = all\ninet_protocols = all\n"
            f"home_mailbox = Maildir/\nsmtpd_sasl_type = dovecot\nsmtpd_sasl_path = private/auth\nsmtpd_sasl_auth_enable = yes\n"
            + ("smtp_sasl_auth_enable = yes\nsmtp_sasl_password_maps = hash:/etc/postfix/sasl_passwd\nsmtp_sasl_security_options = noanonymous\nsmtp_tls_security_level = encrypt\n" if relay else ""))
    ctx.file("/etc/postfix/main.cf", main)
    ctx.file("/etc/mailname", p.domain + "\n")
    ctx.file("/etc/aliases", f"# See man 5 aliases for format\npostmaster:    root\nroot: {p.admin().name}\n")
    if relay:
        u = f"smtp-relay@{p.domain}"
        pw = ctx.lures.password(p) if "amazonaws" not in relay else L.aws_secret(r)[:40]
        ctx.lure("/etc/postfix/sasl_passwd", f"{relay} {u}:{pw}\n", "smtp-relay", {"relay": relay, "user": u, "password": pw}, mode=0o600)
    ctx.file("/etc/dovecot/dovecot.conf", "## Dovecot configuration file\n\nprotocols = imap lmtp\nlisten = *, ::\n!include conf.d/*.conf\n!include_try local.conf\n", category="stock")
    ctx.file("/etc/dovecot/conf.d/10-mail.conf", "mail_location = maildir:~/Maildir\nnamespace inbox {\n  inbox = yes\n}\nmail_privileged_group = mail\n")
    p.extra["mailboxes"] = [e.username for e in p.world.employees[:min(len(p.world.employees), 12)]]


# -- CI -----------------------------------------------------------------------
def ci(ctx: Ctx, v: dict) -> None:
    p, r = ctx.p, ctx.rng.child("ci")
    git = p.peer_or_any("git")
    if p.stack["ci"] == "jenkins":
        p.extra["packages"].append(("jenkins", v.get("jenkins", "2.452.3")))
        home = "/var/lib/jenkins"
        ctx.dir(home, 0o755, "jenkins", "jenkins")
        ctx.file(f"{home}/config.xml", f"<?xml version='1.1' encoding='UTF-8'?>\n<hudson>\n  <version>{v.get('jenkins', '2.452.3')}</version>\n  <numExecutors>{p.cores}</numExecutors>\n  <mode>NORMAL</mode>\n  <useSecurity>true</useSecurity>\n  <authorizationStrategy class=\"hudson.security.FullControlOnceLoggedInAuthorizationStrategy\">\n    <denyAnonymousReadAccess>true</denyAnonymousReadAccess>\n  </authorizationStrategy>\n  <securityRealm class=\"hudson.security.HudsonPrivateSecurityRealm\">\n    <disableSignup>true</disableSignup>\n  </securityRealm>\n  <jdks/>\n  <label>linux docker</label>\n</hudson>\n", user="jenkins", group="jenkins")
        enc = lambda: "{AQAAABAAAAAQ" + base64.b64encode(r.bytes_(48)).decode() + "}"
        tok, can = ctx.lures.token("jenkins-credentials", L.gitlab_token(r))
        creds = (f"<?xml version='1.1' encoding='UTF-8'?>\n<com.cloudbees.plugins.credentials.SystemCredentialsProvider plugin=\"credentials@1337.v60b_d7b_c7b_c9f\">\n  <domainCredentialsMap class=\"hudson.util.CopyOnWriteMap$Hash\">\n    <entry>\n      <com.cloudbees.plugins.credentials.domains.Domain>\n        <specifications/>\n      </com.cloudbees.plugins.credentials.domains.Domain>\n      <java.util.concurrent.CopyOnWriteArrayList>\n"
                 f"        <com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>\n          <scope>GLOBAL</scope>\n          <id>git-deploy</id>\n          <description>{git.name} deploy user</description>\n          <username>deploy</username>\n          <password>{enc()}</password>\n        </com.cloudbees.plugins.credentials.impl.UsernamePasswordCredentialsImpl>\n"
                 f"        <org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>\n          <scope>GLOBAL</scope>\n          <id>gitlab-api-token</id>\n          <description>API token for {git.fqdn}</description>\n          <secret>{enc()}</secret>\n        </org.jenkinsci.plugins.plaincredentials.impl.StringCredentialsImpl>\n"
                 "      </java.util.concurrent.CopyOnWriteArrayList>\n    </entry>\n  </domainCredentialsMap>\n</com.cloudbees.plugins.credentials.SystemCredentialsProvider>\n")
        ctx.lure(f"{home}/credentials.xml", creds, "jenkins-credentials", {"ids": ["git-deploy", "gitlab-api-token"]}, mode=0o644, user="jenkins", group="jenkins")
        ctx.file(f"{home}/secrets/master.key", r.hexstr(512), 0o644, "jenkins", "jenkins", p.install_ts + 7200, "system")
        ctx.stub(f"{home}/secrets/hudson.util.Secret", 272, 0o644, "zero", "jenkins", "jenkins", p.install_ts + 7300, "system")
        for proj in r.sample(["api", "web", "portal", "billing", "reports", "infra", "mobile-backend"], r.randint(3, 5)):
            target = r.pick([h for h in p.peers if h.key in ("web", "app", "db")] or p.peers)
            job = (f"<?xml version='1.1' encoding='UTF-8'?>\n<flow-definition plugin=\"workflow-job@1400.v7fd111b_ec82f\">\n  <description>Build and deploy {proj}</description>\n  <keepDependencies>false</keepDependencies>\n"
                   f"  <definition class=\"org.jenkinsci.plugins.workflow.cps.CpsScmFlowDefinition\" plugin=\"workflow-cps@3894.vd0f0248b_a_fc4\">\n    <scm class=\"hudson.plugins.git.GitSCM\" plugin=\"git@5.2.2\">\n      <userRemoteConfigs>\n        <hudson.plugins.git.UserRemoteConfig>\n          <url>git@{git.fqdn}:{p.org_short}/{proj}.git</url>\n          <credentialsId>git-deploy</credentialsId>\n        </hudson.plugins.git.UserRemoteConfig>\n      </userRemoteConfigs>\n    </scm>\n    <scriptPath>Jenkinsfile</scriptPath>\n  </definition>\n</flow-definition>\n")
            ctx.file(f"{home}/jobs/{proj}/config.xml", job, user="jenkins", group="jenkins")
            n = r.randint(20, 400)
            for b in range(n - r.randint(2, 5), n + 1):
                ts = ctx.clock.recent(20 * DAY)
                ctx.file(f"{home}/jobs/{proj}/builds/{b}/log", f"Started by user {p.admin().full}\nObtained Jenkinsfile from git git@{git.fqdn}:{p.org_short}/{proj}.git\n[Pipeline] node\nRunning on Jenkins in {home}/workspace/{proj}\n[Pipeline] stage (Deploy)\n+ rsync -az dist/ deploy@{target.fqdn}:/srv/{proj}/\nFinished: {r.pick(['SUCCESS', 'SUCCESS', 'SUCCESS', 'FAILURE', 'UNSTABLE'])}\n",
                         user="jenkins", group="jenkins", mtime=ts, category="log")
        ctx.file("/etc/default/jenkins" if _deb(p) else "/etc/sysconfig/jenkins", "NAME=jenkins\nJAVA_ARGS=\"-Djava.awt.headless=true\"\nJENKINS_HOME=/var/lib/$NAME\nHTTP_PORT=8080\n", category="stock")
    else:
        tok, can = ctx.lures.token("gitlab-runner", L.gitlab_runner_token(r))
        cfg = (f"concurrent = {p.cores}\ncheck_interval = 0\nshutdown_timeout = 0\n\n[session_server]\n  session_timeout = 1800\n\n[[runners]]\n  name = \"{p.hostname}\"\n  url = \"https://{git.fqdn}\"\n  id = {r.randint(10, 400)}\n  token = \"{tok}\"\n  token_obtained_at = {p.zone.local(p.install_ts + DAY):%Y-%m-%dT%H:%M:%SZ}\n  token_expires_at = 0001-01-01T00:00:00Z\n  executor = \"docker\"\n  [runners.docker]\n    tls_verify = false\n    image = \"alpine:3.20\"\n    privileged = false\n    volumes = [\"/cache\"]\n    shm_size = 0\n")
        ctx.lure("/etc/gitlab-runner/config.toml", cfg, "gitlab-runner-token", {"url": f"https://{git.fqdn}", "token": tok}, canary=can, mode=0o600)
        p.extra["packages"].append(("gitlab-runner", "17.3.1"))


def docker(ctx: Ctx, v: dict) -> None:
    p, r = ctx.p, ctx.rng.child("docker")
    p.extra["packages"].append(("docker.io" if _deb(p) else "docker-ce", v.get("docker", "24.0")))
    ctx.file("/etc/docker/daemon.json", '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "10m", "max-file": "3"}' + (f',\n  "insecure-registries": ["{p.peer("registry").fqdn}:5000"]' if p.peer("registry") else "") + "\n}\n")
    ctx.dir("/var/lib/docker", 0o710)
    for i in range(r.randint(2, 6)):
        ctx.dir(f"/var/lib/docker/overlay2/{r.hexstr(64)}", 0o710, mtime=ctx.clock.recent(40 * DAY))


def backup_script(ctx: Ctx) -> None:
    p, r = ctx.p, ctx.rng.child("backup")
    bk = p.peer("backup")
    if not bk or p.flavour == "alpine" and r.chance(0.5):
        return
    src = {"database-server": "/var/backups/db", "web-server": "/var/www /etc", "file-server": p.extra.get("share_base", "/srv"),
           "mail-server": "/var/mail /home", "ci-server": "/var/lib/jenkins", "dev-workstation": "/home"}.get(p.role, "/etc")
    h, m = r.randint(0, 4), r.choice([5, 15, 30, 45])
    script = (f"#!/bin/bash\n# Nightly backup of {p.hostname} to {bk.name}\n# {p.admin().full}, {p.zone.local(ctx.clock.config_edit()):%B %Y}\nset -euo pipefail\n\n"
              f"DEST=backup@{bk.fqdn}:/backups/{p.hostname}\nLOG=/var/log/backup.log\nDATE=$(date +%F)\n\n"
              f"echo \"$(date -Is) starting\" >> \"$LOG\"\nrsync -az --delete -e 'ssh -i /root/.ssh/backup_ed25519' {src} \"$DEST/$DATE/\" >> \"$LOG\" 2>&1\n"
              f"ssh -i /root/.ssh/backup_ed25519 backup@{bk.fqdn} \"find /backups/{p.hostname} -maxdepth 1 -mtime +14 -exec rm -rf {{}} +\"\n"
              f"echo \"$(date -Is) done\" >> \"$LOG\"\n")
    ctx.file("/usr/local/bin/backup.sh", script, 0o750)
    if p.flavour == "alpine":
        ctx.file("/etc/periodic/daily/backup", "#!/bin/sh\n/usr/local/bin/backup.sh\n", 0o755)
    else:
        ctx.file("/etc/cron.d/backup", f"# nightly backup to {bk.name}\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n{m} {h} * * * root /usr/local/bin/backup.sh\n")
    p.extra["backup_cron"] = (h, m)
    priv, pub = L.ed25519_keypair(r, f"root@{p.hostname}")
    ctx.lure("/root/.ssh/backup_ed25519", priv, "ssh-private-key", {"target": f"backup@{bk.fqdn}", "public": pub.split()[1]}, mode=0o600)
    ctx.file("/root/.ssh/backup_ed25519.pub", pub, 0o644)
    lines = []
    for i in range(min(14, max(1, (p.now - p.install_ts) // DAY - 1)), 0, -1):
        ts = ctx.clock.rotation(i, h, m)
        d = p.zone.local(ts)
        lines.append(f"{d.isoformat(timespec='seconds')} starting\n{p.zone.local(ts + r.randint(60, 2400)).isoformat(timespec='seconds')} done\n")
    ctx.file("/var/log/backup.log", "".join(lines), 0o640, mtime=ctx.clock.rotation(1, h, m) + 1200, category="log")


NGINX_CONF = ("user {user};\nworker_processes {workers};\npid /run/nginx.pid;\ninclude /etc/nginx/modules-enabled/*.conf;\n\nevents {{\n\tworker_connections 768;\n}}\n\n"
              "http {{\n\tsendfile on;\n\ttcp_nopush on;\n\ttypes_hash_max_size 2048;\n\tserver_tokens off;\n\n\tinclude /etc/nginx/mime.types;\n\tdefault_type application/octet-stream;\n\n"
              "\tssl_protocols TLSv1.2 TLSv1.3;\n\tssl_prefer_server_ciphers on;\n\n\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n\n"
              "\tgzip on;\n\n\tinclude /etc/nginx/conf.d/*.conf;\n\t{include}\n}}\n")
APACHE_CONF = ("# This is the main Apache server configuration file.  It contains the\n# configuration directives that give the server its instructions.\n\n"
               "DefaultRuntimeDir ${APACHE_RUN_DIR}\nPidFile ${APACHE_PID_FILE}\nTimeout 300\nKeepAlive On\nMaxKeepAliveRequests 100\nKeepAliveTimeout 5\n\n"
               "User ${APACHE_RUN_USER}\nGroup ${APACHE_RUN_GROUP}\nHostnameLookups Off\nErrorLog ${APACHE_LOG_DIR}/error.log\nLogLevel warn\n\n"
               "IncludeOptional mods-enabled/*.load\nIncludeOptional mods-enabled/*.conf\nInclude ports.conf\n\n<Directory />\n\tOptions FollowSymLinks\n\tAllowOverride None\n\tRequire all denied\n</Directory>\n\n"
               "AccessFileName .htaccess\nLogFormat \"%h %l %u %t \\\"%r\\\" %>s %O \\\"%{Referer}i\\\" \\\"%{User-Agent}i\\\"\" combined\n\nIncludeOptional conf-enabled/*.conf\nIncludeOptional sites-enabled/*.conf\n")
PG_CONF = ("# -----------------------------\n# PostgreSQL configuration file\n# -----------------------------\n\ndata_directory = '{data}'\n\n"
           "listen_addresses = {listen}\nport = 5432\nmax_connections = 100\nshared_buffers = 1GB\nwork_mem = 8MB\nmaintenance_work_mem = 256MB\n"
           "dynamic_shared_memory_type = posix\nmax_wal_size = 1GB\nmin_wal_size = 80MB\nlog_line_prefix = '%m [%p] %q%u@%d '\nlog_timezone = '{tz}'\n"
           "cluster_name = '{pv}/main'\ndatestyle = 'iso, dmy'\ntimezone = '{tz}'\nlc_messages = 'en_GB.UTF-8'\ndefault_text_search_config = 'pg_catalog.english'\n"
           "include_dir = 'conf.d'\n")
PG_HBA = ("# PostgreSQL Client Authentication Configuration File\n# ===================================================\n\n"
          "# TYPE  DATABASE        USER            ADDRESS                 METHOD\n\n# Database administrative login by Unix domain socket\n"
          "local   all             postgres                                peer\n\n# \"local\" is for Unix domain socket connections only\n"
          "local   all             all                                     peer\n# IPv4 local connections:\nhost    all             all             127.0.0.1/32            scram-sha-256\n"
          "# IPv6 local connections:\nhost    all             all             ::1/128                 scram-sha-256\n")
