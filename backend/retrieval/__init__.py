"""Retrieval of similar historical bug fixes (embeddings + vector store).

Submodules are imported lazily so that lightweight users (e.g. risk scoring in
CI) do not need qdrant-client or fastembed installed.
"""

import importlib

_EXPORTS = {
    "BaseEmbedder": "embedder", "FastEmbedEmbedder": "embedder", "MockEmbedder": "embedder",
    "RepresentationBuilder": "embedder", "BaseVectorStore": "vector_store", "QdrantVectorStore": "vector_store",
    "BugFixIndexer": "indexer", "FunctionRetriever": "retriever", "RepresentationType": "schemas",
    "RetrievalQuery": "schemas", "RetrievedMatch": "schemas", "IndexingStats": "schemas",
    "EvaluationResult": "schemas",
}
__all__ = list(_EXPORTS)


def __getattr__(name):
    if name in _EXPORTS:
        return getattr(importlib.import_module(f"{__name__}.{_EXPORTS[name]}"), name)
    raise AttributeError(name)
