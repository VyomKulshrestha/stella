# Stella backend: the hosted leaderboard + billing webhook (`stella serve-leaderboard`).
# A plain standard-library HTTP server; the only dependency is `cryptography` (pulled by the install).
# No agents ever run here -- this image only serves study results produced elsewhere.
FROM python:3.12-slim

WORKDIR /app
COPY . .
RUN pip install --no-cache-dir -e "."

# The sqlite store holds issued access keys + ingested studies. MOUNT A PERSISTENT VOLUME at /data in
# production, or issued keys are lost on every redeploy.
ENV STELLA_DB=/data/studies.db
VOLUME ["/data"]

# Bind all interfaces inside the container; most hosts inject $PORT (defaults to 8700 otherwise).
ENV HOST=0.0.0.0
EXPOSE 8700

CMD ["python", "-m", "blackbox", "serve-leaderboard"]
