FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && useradd -r -u 10001 -m mdm && mkdir -p /data/tmp /shared && chown -R mdm /data /shared
COPY mdmapp /srv/mdmapp
WORKDIR /srv
USER mdm
EXPOSE 8080
# --proxy-headers off: the client IP comes only from nginx's X-Real-IP (see security.client_ip)
CMD ["uvicorn", "mdmapp.web:app", "--host", "0.0.0.0", "--port", "8080", "--no-proxy-headers", "--no-server-header", "--limit-concurrency", "100"]
