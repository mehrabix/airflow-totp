FROM apache/airflow:3.4.1

USER airflow

RUN pip install --no-cache-dir "pyotp==2.12.5" "segno==1.6.6" "airflow-dagsmith==0.2.0"

COPY --chown=airflow:root totp_auth /opt/airflow/totp_auth

ENV PYTHONPATH=/opt/airflow
