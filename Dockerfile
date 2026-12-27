
FROM python:3.12-slim

WORKDIR /app

# Copy dependencies
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy project files
COPY main.py .
COPY websites.txt .
COPY modules/ ./modules/

# Create reports directory
RUN mkdir -p reports

# Run the TLS Auditor
CMD ["python", "main.py"]
