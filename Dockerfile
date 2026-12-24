FROM python:3.14-alpine
COPY ip_server.py /
USER nobody
ENV PYTHONUNBUFFERED=1
EXPOSE 3000
ENTRYPOINT ["python", "/ip_server.py"]
