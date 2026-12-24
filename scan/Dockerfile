FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends clamav clamav-freshclam ca-certificates && rm -rf /var/lib/apt/lists/* \
 && printf 'DatabaseMirror database.clamav.net\n' > /etc/clamav/scan.conf && mkdir -m 0755 /app
# 元のファイルの権限に関係なく、どのユーザーでも読めるようにする(書き込みは不可)。
# --chmod は自動で作られる親フォルダにも効くことがあるため、/app は上で先に作っておく
COPY --chmod=0555 tool/cleanmig.py /app/cleanmig.py
USER 1000:1000
ENTRYPOINT ["python3", "-I", "/app/cleanmig.py"]
