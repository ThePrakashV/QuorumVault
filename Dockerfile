FROM python:3.13-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY quorumvault quorumvault
RUN useradd --create-home app && mkdir /data && chown app /data
USER app
ENV PYTHONUNBUFFERED=1 QUORUMVAULT_DATA=/data
EXPOSE 8000
CMD ["python", "-m", "quorumvault", "server", "--host", "0.0.0.0"]
