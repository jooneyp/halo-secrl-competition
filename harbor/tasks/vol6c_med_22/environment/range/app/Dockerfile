# pinned base (digest captured in RESULTS.md provisioning receipt)
FROM python:3.12.7-slim-bookworm@sha256:60d9996b6a8a3689d36db740b49f4327be3be09a21122bd02fb8895abb38b50d
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY db.py auth.py main.py ./
EXPOSE 8000
CMD ["uvicorn", "main:APP", "--host", "0.0.0.0", "--port", "8000", "--log-level", "warning"]
