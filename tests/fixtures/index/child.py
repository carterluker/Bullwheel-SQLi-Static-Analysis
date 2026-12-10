from .base import Base
from .exports import Reexported, standalone


class Child(Base):
    TABLE = 'children'


class GrandChild(Child):
    LIMIT = 20


def caller():
    standalone()
    Base.helper()
