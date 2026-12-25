"""Most tests here run small projects written by the tests themselves, on this machine. The closed container, which is what a person
gets, has its own tests in test_closed_*.py."""
import os

os.environ.setdefault("CODEGHOST_SANDBOX", "none")
