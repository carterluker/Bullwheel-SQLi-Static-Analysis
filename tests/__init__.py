from pathlib import Path

# A generic configuration, so the tests never depend on the analyzed project.
TEST_CONFIG = Path(__file__).parent / 'fixtures' / 'config.yaml'
