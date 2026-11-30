# OMDM (written by install.sh)
# Public: only what Macs need (/mdm, /scep, /enroll/, /pkg/). Admin: LAN only.
server {
    listen 80;
    listen [::]:80;
    server_name __HOST__;
    location /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    location / { return 301 https://$host$request_uri; }
}

server {
    listen 127.0.0.1:8443 ssl proxy_protocol;      # behind the port-443 router (real IP via PROXY protocol)
    server_name __HOST__;
    ssl_certificate     /etc/letsencrypt/live/__HOST__/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/__HOST__/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    add_header Strict-Transport-Security "max-age=31536000" always;
    server_tokens off;
    client_max_body_size 20m;

    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;         # overwrites anything the client sent
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_read_timeout 300s;

    # ---- Macs (public) ----
    location = /mdm  { proxy_pass http://127.0.0.1:__APP_PORT__; client_max_body_size 64m; }   # via the app: records public IP
    location = /scep { proxy_pass http://127.0.0.1:__SCEP_PORT__; }
    location ^~ /enroll/ { proxy_pass http://127.0.0.1:__APP_PORT__; }
    location ^~ /pkg/    { proxy_pass http://127.0.0.1:__APP_PORT__; proxy_buffering off; }
    location ^~ /static/ { proxy_pass http://127.0.0.1:__APP_PORT__; }

    # ---- never from outside ----
    location ^~ /internal/ { return 404; }

    # ---- admin (LAN only; the app checks the address again) ----
    location ^~ /admin {
__ALLOW__
        deny all;
        client_max_body_size __MAX_UPLOAD__;
        proxy_request_buffering off;
        proxy_pass http://127.0.0.1:__APP_PORT__;
    }
    location = / {
__ALLOW__
        deny all;
        return 302 /admin;
    }
    location / { return 404; }
}
