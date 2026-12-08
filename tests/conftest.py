"""Tests run against the deterministic simulator regardless of the developer's
environment; tests of real providers configure one explicitly."""
import os

os.environ["LLM_PROVIDER"] = "simulation"
os.environ["AI_GUARD_PROVIDER"] = "simulation"
