FROM python:3.11-slim

WORKDIR /app
COPY firewall.py .

# NET_ADMIN and NET_RAW are required for AF_PACKET raw sockets
# They are granted at container runtime with --cap-add

CMD ["python3", "-u", "firewall.py"]
