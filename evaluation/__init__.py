"""CodeGhost evaluation suite. Import the module you need (``evaluation.bench``, ``evaluation.retrieval_eval``, ...)."""

__all__ = ["evaluate_retrieval", "run_representation_experiment"]


def __getattr__(name: str):                    # loaded on first use: the other benchmarks don't need its packages
    if name in __all__:
        from evaluation import retrieval_eval
        return getattr(retrieval_eval, name)
    raise AttributeError(name)
