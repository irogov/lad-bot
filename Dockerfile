FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    DATA_DIR=/app/data \
    PORT=8080 \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

WORKDIR /app

# Install CA certs + Russian Trusted Root & Sub CA (Минцифры) with explicit PEM validation
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
    && mkdir -p /usr/local/share/ca-certificates/russian-trusted \
    && for item in \
        "russian_trusted_root_ca_pem.crt:russian_trusted_root_ca.crt" \
        "russian_trusted_sub_ca_pem.crt:russian_trusted_sub_ca.crt"; do \
        src="${item%%:*}"; dst="/usr/local/share/ca-certificates/russian-trusted/${item##*:}"; \
        if curl -fsSL --retry 3 --connect-timeout 10 "https://gu-st.ru/content/lending/${src}" -o "${dst}" \
            && grep -q "BEGIN CERTIFICATE" "${dst}"; then \
            echo "Installed ${dst}"; \
        else \
            rm -f "${dst}"; \
            echo "WARNING: could not fetch valid PEM for ${src}, continuing with system CAs"; \
        fi; \
    done \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .
COPY app ./app
COPY scripts ./scripts

RUN mkdir -p /app/data

EXPOSE 8080

CMD ["python", "-m", "app.main"]
