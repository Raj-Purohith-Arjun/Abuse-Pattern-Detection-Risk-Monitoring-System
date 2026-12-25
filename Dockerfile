FROM python:3.11-slim

WORKDIR /app

# Dependencies first, so a source change does not reinstall them.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY setup.py README.md ./
COPY src/ src/
COPY config/ config/
RUN pip install --no-cache-dir --no-deps -e .

ENTRYPOINT ["abuse-detection"]
CMD ["demo"]
