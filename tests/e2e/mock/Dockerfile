FROM python:3.13-alpine
RUN pip install --no-cache-dir --root-user-action=ignore asyncssh==2.21.1 cryptography
WORKDIR /mock
COPY *.py /mock/
CMD ["python", "-u", "mock.py"]
