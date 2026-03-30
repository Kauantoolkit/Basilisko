"""Interface base para todas as ferramentas."""
from abc import ABC, abstractmethod
from typing import Any
from agent.killswitch import check as killswitch_check


class BaseTool(ABC):
    name: str = "base"

    def run(self, target: str, **kwargs) -> dict[str, Any]:
        killswitch_check()
        return self._run(target, **kwargs)

    @abstractmethod
    def _run(self, target: str, **kwargs) -> dict[str, Any]:
        """Implementação da ferramenta. Retorna dict com resultados."""
        ...
