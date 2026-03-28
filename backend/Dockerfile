FROM python:3.11-slim
RUN apt update && apt install -y binutils libpcap-dev git build-essential g++ libgomp1 && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
# Fix: older volatility3 uses mandatory set_type_class for module_sect_attr which
# crashes on ISFs that don't export it. Promote to optional_set_type_class.
RUN sed -i 's/self\.set_type_class("module_sect_attr"/self.optional_set_type_class("module_sect_attr"/g' \
    /usr/local/lib/python3.11/site-packages/volatility3/framework/symbols/linux/__init__.py
RUN mkdir -p /app/dumps /app/symbols /app/models /app/cases
COPY . .
EXPOSE 8000
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
