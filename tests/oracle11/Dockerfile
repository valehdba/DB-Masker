# Test client for Oracle 11g: python-oracledb in thick mode with Instant Client 19 (Linux x86-64).
FROM python:3.12-slim-bookworm
RUN apt-get update -qq && apt-get install -y -qq libaio1 curl unzip >/dev/null \
 && curl -fsSL -o /tmp/ic.zip https://download.oracle.com/otn_software/linux/instantclient/1924000/instantclient-basiclite-linux.x64-19.24.0.0.0dbru.zip \
 && unzip -q /tmp/ic.zip -d /opt && rm /tmp/ic.zip && mv /opt/instantclient_* /opt/instantclient
ENV LD_LIBRARY_PATH=/opt/instantclient
RUN pip install -q "psycopg[binary]" PyMySQL pymssql "oracledb>=2.4,<4" cryptography "keyring>=24" pytest
