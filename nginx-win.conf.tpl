# Windows MDM host (only used by Windows PCs): enrollment + OMA-DM management.
server {
    listen 80;
    listen [::]:80;
    server_name __WINHOST__;
    location /.well-known/acme-challenge/ { root /var/www/letsencrypt; }
    # Windows asks for discovery over plain http first and does not follow redirects (MS-MDE2)
    location = /EnrollmentServer/Discovery.svc {
        proxy_pass http://127.0.0.1:__APP_PORT__;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_buffering off;
    }
    location / { return 301 https://$host$request_uri; }
}
server {
    listen 127.0.0.1:8443 ssl proxy_protocol;
    server_name __WINHOST__;
    ssl_certificate     /etc/letsencrypt/live/__WINHOST__/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/__WINHOST__/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    client_max_body_size 1m;

    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Proto https;
    proxy_buffering off;                    # Windows refuses chunked/odd responses

    location ^~ /EnrollmentServer/ { proxy_pass http://127.0.0.1:__APP_PORT__; }
    location = /ManagementServer/MDM.svc { proxy_pass http://127.0.0.1:__APP_PORT__; }
    location / { return 404; }
}
