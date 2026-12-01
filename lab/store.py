"""Bounded in-memory document storage and ownership checks."""

from dataclasses import dataclass
from threading import Lock
from uuid import UUID, uuid4

DOCUMENT_QUOTA = 100


@dataclass(frozen=True)
class Document:
    id: UUID
    owner: str
    title: str
    body: str


class DocumentStore:
    def __init__(self) -> None:
        self._lock = Lock()
        self._documents = {
            document.id: document
            for number, owner in enumerate(("alice", "bob"), start=1)
            for document in (Document(UUID(int=number), owner, f"{owner.title()} notes", "Synthetic lab data"),)
        }

    def list_visible(self, username: str, is_admin: bool, offset: int, limit: int) -> list[Document]:
        with self._lock:
            visible = [
                doc for doc in self._documents.values() if is_admin or doc.owner == username
            ]
        return visible[offset:offset + limit]

    def get_visible(self, doc_id: UUID, username: str, is_admin: bool) -> Document | None:
        with self._lock:
            doc = self._documents.get(doc_id)
            if doc is None or (doc.owner != username and not is_admin):
                return None
            return doc

    def create(self, username: str, title: str, body: str) -> Document | None:
        with self._lock:
            if sum(doc.owner == username for doc in self._documents.values()) >= DOCUMENT_QUOTA:
                return None
            doc = Document(uuid4(), username, title, body)
            self._documents[doc.id] = doc
            return doc

    def delete_owned(self, doc_id: UUID, username: str) -> bool:
        with self._lock:
            doc = self._documents.get(doc_id)
            if doc is None or doc.owner != username:
                return False
            del self._documents[doc_id]
            return True
