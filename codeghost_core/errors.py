class PipelineError(RuntimeError):
    """A problem the user can act on (bad URL, private repo, ...). The message is meant to be shown as is."""
