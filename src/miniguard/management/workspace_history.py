"""User-local workspace history; deleting history never removes project data."""
from __future__ import annotations

import os
from pathlib import Path

from miniguard.vault.accounts import AccountListStore


class WorkspaceHistory(AccountListStore):
    """Reuse protected atomic list storage and its cross-process transaction lock."""

    def __init__(self, data_dir: Path, initial: Path, *, protected: bool = True):
        super().__init__(data_dir / ('workspace-history.dpapi' if protected else 'workspace-history.txt'),
                         protected=protected)
        with self._transaction():
            if not self.storage_path.exists():
                self._save_atomic([str(initial)])
            self._refresh()

    def remember(self, workspace: Path) -> None:
        value = str(workspace)
        # Paths can contain terminal control characters; never serialize them as
        # separate line-based records.
        if any(c in value for c in '\r\n\0'):
            raise ValueError('Invalid workspace path')
        with self._transaction():
            self._refresh()
            updated = [value] + [p for p in self._accounts if os.path.normcase(p) != os.path.normcase(value)]
            self._save_atomic(updated[:50])
            self._refresh()

    def items(self) -> list[str]:
        return list(self.list_accounts())
