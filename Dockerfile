FROM python:3.12-slim
WORKDIR /opt/vault
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd -u 10001 -m examiner && mkdir /data && chown examiner /data
COPY --chown=examiner main.py verify.py index.html archive.py ./
USER examiner
ENV VAULT_DIR=/data PYTHONDONTWRITEBYTECODE=1
VOLUME /data
EXPOSE 8100
CMD ["python","-m","uvicorn","main:app","--host","0.0.0.0","--port","8100"]
