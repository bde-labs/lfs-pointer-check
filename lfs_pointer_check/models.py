from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    file: str
    check: str
    severity: str
    code: str
    message: str

    def format_text(self) -> str:
        return f"{self.file} {self.check} {self.severity}: {self.message}"

    def to_dict(self) -> dict[str, str]:
        return asdict(self)
