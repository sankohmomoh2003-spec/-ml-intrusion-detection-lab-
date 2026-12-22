FROM python:3.12-slim
RUN echo 'Acquire::Retries "5";' > /etc/apt/apt.conf.d/80retries
# gcc is deliberately omitted: numpy/pandas/scipy/scikit-learn/xgboost all ship manylinux wheels
# for cp312, and skipping the compiler toolchain avoids a very large, flaky download.
RUN apt-get update && apt-get install -y --no-install-recommends tcpdump libpcap0.8 iproute2 \
    && rm -rf /var/lib/apt/lists/*
COPY requirements.txt /tmp/requirements.txt
# --retries/--timeout: the build network here is slow and occasionally drops mid-download,
# which trips pip's default 15s read-timeout on large wheels (xgboost, pandas).
RUN pip install --no-cache-dir --retries 15 --timeout 120 -r /tmp/requirements.txt
# cicflowmeter 0.5.0 has a positional-argument bug that crashes main() on startup; fix it in place.
COPY patch_cicflowmeter.py /tmp/patch_cicflowmeter.py
RUN python3 /tmp/patch_cicflowmeter.py
COPY run_sensor.sh /run_sensor.sh
RUN chmod +x /run_sensor.sh
WORKDIR /project
CMD ["/run_sensor.sh"]
