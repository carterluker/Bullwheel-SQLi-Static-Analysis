from .base import Base
from .exports import Reexported, standalone


class Child(Base):
    TABLE_NAME = 'Children'


class GrandChild(Child):
    LIMIT = 20


def caller():
    standalone()
    Base.helper()
