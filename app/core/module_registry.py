from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ModuleDefinition:
    code: str
    name: str
    description: str
    permissions: frozenset[str]


class ModuleRegistry:
    """Central registry of pluggable ERP modules and their RBAC permissions."""

    def __init__(self) -> None:
        self._modules: dict[str, ModuleDefinition] = {}

    def register(self, module: ModuleDefinition) -> None:
        self._modules[module.code] = module

    def get(self, code: str) -> ModuleDefinition | None:
        return self._modules.get(code)

    def exists(self, code: str) -> bool:
        return code in self._modules

    def list_all(self) -> list[ModuleDefinition]:
        return list(self._modules.values())

    def all_permissions_for_modules(self, module_codes: frozenset[str]) -> frozenset[str]:
        perms: set[str] = set()
        for code in module_codes:
            mod = self._modules.get(code)
            if mod:
                perms.update(mod.permissions)
        return frozenset(perms)


module_registry = ModuleRegistry()

# Core ERP modules registered by default; future plugins call `module_registry.register(...)`
module_registry.register(
    ModuleDefinition(
        code="core_iam",
        name="Users & Access Control",
        description="Organization users, roles, and permissions management.",
        permissions=frozenset(
            {
                "users:read",
                "users:write",
                "roles:read",
                "roles:write",
                "audit:read",
            }
        ),
    )
)
module_registry.register(
    ModuleDefinition(
        code="catalog",
        name="Catalog (Products & Services)",
        description="Categories and customizable catalog items.",
        permissions=frozenset({"catalog:read", "catalog:write"}),
    )
)
module_registry.register(
    ModuleDefinition(
        code="inventory",
        name="Inventory & Stock Ledger",
        description="Locations and append-only stock movements.",
        permissions=frozenset({"inventory:read", "inventory:write"}),
    )
)
module_registry.register(
    ModuleDefinition(
        code="batch_expiry",
        name="Batch, Lot & Expiry Tracking",
        description="FEFO/FIFO batch tracking for regulated or perishable goods.",
        permissions=frozenset({"batches:read", "batches:write"}),
    )
)
module_registry.register(
    ModuleDefinition(
        code="parties",
        name="Parties & Contacts",
        description="Customers, patients, suppliers, members, or custom contact roles.",
        permissions=frozenset({"parties:read", "parties:write"}),
    )
)
module_registry.register(
    ModuleDefinition(
        code="billing",
        name="Orders, Invoices & Payments",
        description="Sales/service orders, tax calculation, invoicing, and payment tracking.",
        permissions=frozenset({"billing:read", "billing:write"}),
    )
)
