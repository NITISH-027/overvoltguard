FROM python:3.10-slim
RUN useradd --create-home --uid 10001 app
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY src ./src
COPY docs ./docs
COPY render_start.py .
USER app
ENV PYTHONDONTWRITEBYTECODE=1 PORT=10000
EXPOSE 10000
CMD ["python", "render_start.py"]
