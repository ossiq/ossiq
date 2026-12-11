"""Projects what updating a direct dependency does to the rest of the tree.

`simulate.simulate_single` is the entry point: it projects the candidate's requirements, then checks the peers that
bind it. `projection` finds the version an install would pick, and the other modules cover one package manager's
copy model or one kind of peer edge each.
"""
