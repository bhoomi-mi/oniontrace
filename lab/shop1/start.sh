#!/bin/sh
nginx
exec su -s /bin/sh debian-tor -c "tor -f /etc/tor/torrc"
