FROM python:3.11-slim

WORKDIR /app

# Install system deps
RUN apt-get update && apt-get install -y \\
    nodejs \\
    npm \\
    curl \\
    && rm -rf /var/lib/apt/lists/*

# Copy & install Python deps
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# JS deps
COPY js_analyzer/ ./js_analyzer/
RUN cd js_analyzer && npm install && cd ..

# Copy app
COPY . .

# Expose port
EXPOSE 8080

# Safety: dry-run default
ENV DRY_RUN=true

ENTRYPOINT ["python", "run.py"]
