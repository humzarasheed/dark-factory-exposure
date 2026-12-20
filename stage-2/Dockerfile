FROM python:3.13-slim
WORKDIR /app
COPY service.py fleet.py validation.py dashboard.html ./
ENV DATABASE=/data/fleet.sqlite
RUN mkdir /data && chown nobody /data
USER nobody
CMD ["python", "-B", "service.py"]
