FROM python:3.11-slim

WORKDIR /app

# iputils-ping so the admin "test the server" tool can actually ping a host.
RUN apt-get update && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . /app

# Only the application log needs to be writable by the runtime user.
RUN groupadd --gid 10001 notesapp \
    && useradd --uid 10001 --gid notesapp --no-create-home --shell /usr/sbin/nologin notesapp \
    && chmod -R go-w /app \
    && install -d -o notesapp -g notesapp -m 0750 /var/log/notesapp \
    && install -o notesapp -g notesapp -m 0640 /dev/null /var/log/notesapp/app.log

USER notesapp:notesapp

EXPOSE 5000

CMD ["sh", "-c", "python login_limits.py --reset-for-lab && python migrate_comments.py && exec python app.py"]
