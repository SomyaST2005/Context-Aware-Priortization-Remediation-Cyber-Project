"""
Models added for scan-based imports (host discovery, vulnerability reports).

Kept in a separate module so the original models stay untouched. New tables
are created by Base.metadata.create_all; no existing table is altered.
"""
from sqlalchemy import Column, ForeignKey, Integer, String

from backend.app.models.database import Base


class AssetService(Base):
    """An open port / service observed on an asset by a host discovery scan."""
    __tablename__ = "asset_services"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scenario_id = Column(String, ForeignKey("scenarios.id"), nullable=False, index=True)
    asset_id = Column(String, ForeignKey("assets.id"), nullable=False, index=True)
    port = Column(Integer, nullable=False)
    protocol = Column(String, nullable=False, default="tcp")
    service_name = Column(String, nullable=True)
    product = Column(String, nullable=True)
    version = Column(String, nullable=True)
