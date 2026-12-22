FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      openssh-server vsftpd python3 python3-flask iproute2 procps stunnel4 openssl \
    && rm -rf /var/lib/apt/lists/* && mkdir -p /run/sshd /var/run/vsftpd/empty
# Deliberately weak credentials: this box exists to be attacked, inside an isolated lab network only.
RUN useradd -m -s /bin/bash labuser && echo 'labuser:password123' | chpasswd \
 && printf 'listen=YES\nlisten_ipv6=NO\nlocal_enable=YES\nwrite_enable=NO\nanonymous_enable=NO\nsecure_chroot_dir=/var/run/vsftpd/empty\nseccomp_sandbox=NO\n' > /etc/vsftpd.conf
# A TLS front-end on :443 (stunnel, proxying to the plain app on :80) so the Heartbleed
# scenario has a real TLS Heartbeat extension to send malformed requests against. Current
# OpenSSL/stunnel are patched against CVE-2014-0160, so no memory is actually leaked - this
# is for exercising the IDS's flow-shape detection, not re-creating the historical exploit.
RUN openssl req -x509 -newkey rsa:2048 -keyout /etc/stunnel/key.pem -out /etc/stunnel/cert.pem \
      -days 3650 -nodes -subj "/CN=victim.lab" \
 && cat /etc/stunnel/key.pem /etc/stunnel/cert.pem > /etc/stunnel/stunnel.pem \
 && printf 'pid=/var/run/stunnel.pid\n[https]\naccept=443\nconnect=127.0.0.1:80\ncert=/etc/stunnel/stunnel.pem\n' > /etc/stunnel/stunnel.conf
COPY app.py /app/app.py
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 21 22 80 443
CMD ["/entrypoint.sh"]
