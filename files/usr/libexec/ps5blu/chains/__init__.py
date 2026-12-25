"""Post-KASLR-leak payload builders."""
from chains.relapse import build_chain_relapse

BUILDERS = {
    'relapse': build_chain_relapse,
}
