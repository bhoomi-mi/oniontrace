FROM debian:12-slim
RUN apt-get update && apt-get install -y --no-install-recommends tor nginx \
    && rm -rf /var/lib/apt/lists/*
COPY torrc /etc/tor/torrc
COPY site/ /var/www/html/
COPY start.sh /start.sh
RUN chmod +x /start.sh
CMD ["/start.sh"]
