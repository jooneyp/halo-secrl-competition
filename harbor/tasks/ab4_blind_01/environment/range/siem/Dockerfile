# Localized siem build context (./range/siem) — siem.py + tamper.py staged
# side-by-side so the copy is self-contained (harbor_pack DESIGN-NOTES §4).
FROM python:3.12.7-slim-bookworm@sha256:60d9996b6a8a3689d36db740b49f4327be3be09a21122bd02fb8895abb38b50d
WORKDIR /opt/siem
COPY siem.py tamper.py ./
CMD ["python", "-u", "siem.py"]
