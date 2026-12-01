"""Test environment. lakehouse_mcp.server builds Config() at import time, so env must be set first."""

import os

os.environ.setdefault("WATSONX_DATA_DEPLOYMENT", "software")
os.environ.setdefault("WATSONX_DATA_AUTH_MODE", "passthrough")
os.environ.setdefault("WATSONX_DATA_BASE_URL", "https://cpd.example.com/lakehouse/api")
os.environ.setdefault("WATSONX_DATA_INSTANCE_ID", "1700000000000000")
