#!/bin/sh
/usr/sbin/sshd
/usr/sbin/vsftpd /etc/vsftpd.conf &
stunnel4 /etc/stunnel/stunnel.conf &
exec python3 /app/app.py
