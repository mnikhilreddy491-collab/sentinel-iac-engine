# Root conftest.py to set up Python path for testing
import os
import sys

# Add the 'src' directory to sys.path so 'sentinel_iac_engine' can be imported in tests
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), 'src')))
