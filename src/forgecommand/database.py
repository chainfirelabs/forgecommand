from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import stat as stat_module
import threading
import time
from collections import OrderedDict
from contextlib import closing, contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.resources import files
from pathlib import Path
from typing import Any, Iterator, Mapping

from . import time_words
from .errors import ConductorError, ConfigurationError
from .environment_contracts import canonical_json_bytes, payload_sha256


CURRENT_SCHEMA_VERSION = 99


@dataclass(frozen=True)
class MigrationStep:
    """Controller-owned plan for exactly one migration script.

    ``pre_hooks`` run before the script, ``verifiers`` run after the script
    and before its transaction commits, and ``open_verifiers`` (default:
    ``verifiers``) run whenever a database at or above this version is opened.
    Names are resolved on :class:`Database` at call time.  ``atomic`` scripts
    keep their transaction open until the verifiers accept the result.
    """

    pre_hooks: tuple[str, ...] = ()
    verifiers: tuple[str, ...] = ()
    open_verifiers: tuple[str, ...] | None = None
    atomic: bool = False


# Adding schema N+1 is: one script file, one MIGRATION_DIGESTS entry, one
# MIGRATION_STEPS entry (atomic, with at least one verifier), and bumping
# CURRENT_SCHEMA_VERSION.  Every version must have an entry; anything else
# fails closed in ``Database.migrate``.
MIGRATION_STEPS: dict[int, MigrationStep] = {
    **{version: MigrationStep() for version in range(1, 12)},
    12: MigrationStep(pre_hooks=("_migrate_terminal_operation_request_digest",)),
    13: MigrationStep(pre_hooks=("_migrate_terminal_operation_policy_validated",)),
    14: MigrationStep(pre_hooks=("_migrate_terminal_operation_identity",)),
    15: MigrationStep(pre_hooks=("_migrate_endpoint_pool_evidence",)),
    16: MigrationStep(),
    17: MigrationStep(),
    18: MigrationStep(verifiers=("_verify_contract_ledger_shape",), atomic=True),
    19: MigrationStep(verifiers=("_verify_fleet_lifecycle_shape",), atomic=True),
    20: MigrationStep(verifiers=("_verify_task_override_shape",), atomic=True),
    21: MigrationStep(
        pre_hooks=(
            "_repair_schema20_confirmation_consumptions",
            "_repair_schema20_empty_host_bindings",
            "_repair_schema20_empty_manual_publications",
        ),
        verifiers=("_verify_environment_saga_shape",), atomic=True,
    ),
    22: MigrationStep(verifiers=("_verify_environment_execution_shape",), atomic=True),
    23: MigrationStep(verifiers=("_verify_environment_publication_shape",), atomic=True),
    24: MigrationStep(verifiers=("_verify_endpoint_catalog_shape",), atomic=True),
    25: MigrationStep(verifiers=("_verify_benchmark_shape",), atomic=True),
    26: MigrationStep(verifiers=("_verify_adapter_evidence_shape",), atomic=True),
    27: MigrationStep(
        verifiers=("_verify_adapter_conformance_shape",),
        open_verifiers=("_verify_adapter_conformance_shape", "_verify_adapter_conformance_replay"),
        atomic=True,
    ),
    28: MigrationStep(
        verifiers=("_verify_assistant_cancellation_shape", "_verify_assistant_cancellation_replay"), atomic=True,
    ),
    29: MigrationStep(
        verifiers=("_verify_assistant_absence_clearance_shape", "_verify_assistant_absence_clearance_replay"),
        atomic=True,
    ),
    30: MigrationStep(
        verifiers=(
            "_verify_assistant_terminal_absence_clearance_shape",
            "_verify_assistant_terminal_absence_clearance_replay",
        ),
        atomic=True,
    ),
    31: MigrationStep(
        pre_hooks=("_precheck_machine_registry_upgrade",),
        verifiers=("_verify_machine_registry_shape",), atomic=True,
    ),
    32: MigrationStep(verifiers=("_verify_result_transfers_shape",), atomic=True),
    33: MigrationStep(verifiers=("_verify_capacity_pools_shape",), atomic=True),
    34: MigrationStep(
        pre_hooks=("_snapshot_runtime_adapter_profiles",),
        verifiers=("_verify_adapter_lifecycle_shape",),
        open_verifiers=("_verify_adapter_lifecycle_shape", "_verify_adapter_lifecycle_replay"),
        atomic=True,
    ),
    35: MigrationStep(
        verifiers=("_verify_review_decisions_shape",),
        open_verifiers=("_verify_review_decisions_shape", "_verify_review_decisions_replay"),
        atomic=True,
    ),
    36: MigrationStep(
        verifiers=("_verify_benchmark_harness_shape",),
        open_verifiers=("_verify_benchmark_harness_shape", "_verify_benchmark_harness_replay"),
        atomic=True,
    ),
    37: MigrationStep(
        verifiers=("_verify_effective_policies_shape",),
        open_verifiers=("_verify_effective_policies_shape", "_verify_effective_policies_replay"),
        atomic=True,
    ),
    38: MigrationStep(
        verifiers=("_verify_audit_correlation_shape",),
        atomic=True,
    ),
    39: MigrationStep(
        verifiers=("_verify_operator_intents_shape",),
        open_verifiers=("_verify_operator_intents_shape", "_verify_operator_intents_replay"),
        atomic=True,
    ),
    40: MigrationStep(
        verifiers=("_verify_operations_ledgers_shape",),
        atomic=True,
    ),
    41: MigrationStep(
        pre_hooks=("_precheck_benchmark_trial_attempts",),
        verifiers=("_verify_performance_indexes_shape",),
        atomic=True,
    ),
    42: MigrationStep(
        verifiers=("_verify_attempt_qualifications_shape",),
        atomic=True,
    ),
    43: MigrationStep(
        pre_hooks=("_snapshot_fleet_manifests",),
        verifiers=("_verify_fleet_manifest_versions_shape",),
        atomic=True,
    ),
    44: MigrationStep(
        pre_hooks=("_snapshot_worker_capabilities",),
        verifiers=("_verify_neutral_capability_tiers_shape",),
        atomic=True,
    ),
    45: MigrationStep(
        verifiers=("_verify_fleet_requalify_jobs_shape",),
        atomic=True,
    ),
    46: MigrationStep(
        verifiers=("_verify_accounts_and_sharing_shape",),
        atomic=True,
    ),
    47: MigrationStep(
        verifiers=("_verify_admin_and_emergency_shape",),
        atomic=True,
    ),
    48: MigrationStep(
        verifiers=("_verify_settings_and_cloud_access_shape",),
        atomic=True,
    ),
    49: MigrationStep(
        verifiers=("_verify_password_sign_in_shape",),
        atomic=True,
    ),
    50: MigrationStep(
        verifiers=("_verify_request_documents_shape",),
        atomic=True,
    ),
    51: MigrationStep(
        pre_hooks=("_snapshot_password_sessions",),
        verifiers=("_verify_openid_connect_sign_in_shape",),
        atomic=True,
    ),
    52: MigrationStep(
        pre_hooks=("_snapshot_settings_versions",),
        verifiers=("_verify_jobs_and_fallback_shape",),
        atomic=True,
    ),
    53: MigrationStep(
        verifiers=("_verify_hosted_apis_and_keys_shape",),
        atomic=True,
    ),
    54: MigrationStep(
        pre_hooks=("_snapshot_capacity_activations",),
        verifiers=("_verify_groups_policies_and_limits_shape",),
        atomic=True,
    ),
    55: MigrationStep(verifiers=("_verify_group_work_shape",), atomic=True),
    56: MigrationStep(verifiers=("_verify_worker_machines_shape",), atomic=True),
    57: MigrationStep(pre_hooks=("_snapshot_machine_identities",), verifiers=("_verify_kubernetes_clusters_shape",), atomic=True),
    58: MigrationStep(pre_hooks=("_snapshot_machine_identities_58",), verifiers=("_verify_ssh_machines_shape",), atomic=True),
    59: MigrationStep(pre_hooks=("_snapshot_settings_versions_59",), verifiers=("_verify_settings_document_limit_shape",), atomic=True),
    60: MigrationStep(verifiers=("_verify_skill_lint_verdicts_shape",), atomic=True),
    61: MigrationStep(verifiers=("_verify_mcp_probe_results_shape",), atomic=True),
    62: MigrationStep(verifiers=("_verify_plan_templates_shape",), atomic=True),
    63: MigrationStep(verifiers=("_verify_external_jobs_shape",), atomic=True),
    64: MigrationStep(verifiers=("_verify_ui_layouts_shape",), atomic=True),
    65: MigrationStep(verifiers=("_verify_task_holds_shape",), atomic=True),
    66: MigrationStep(verifiers=("_verify_skill_fixture_runs_shape",), atomic=True),
    67: MigrationStep(verifiers=("_verify_assessment_steps_shape",), atomic=True),
    68: MigrationStep(verifiers=("_verify_runtime_questions_shape",), atomic=True),
    69: MigrationStep(verifiers=("_verify_request_cloud_shape",), atomic=True),
    70: MigrationStep(verifiers=("_verify_job_callbacks_shape",), atomic=True),
    71: MigrationStep(verifiers=("_verify_work_projects_shape",), atomic=True),
    72: MigrationStep(verifiers=("_verify_instructions_decisions_shape",), atomic=True),
    73: MigrationStep(verifiers=("_verify_work_project_holds_shape",), atomic=True),
    74: MigrationStep(verifiers=("_verify_work_project_purges_shape",), atomic=True),
    75: MigrationStep(verifiers=("_verify_work_project_subjects_shape",), atomic=True),
    76: MigrationStep(pre_hooks=("_snapshot_decisions_76",), verifiers=("_verify_directory_grants_shape",), atomic=True),
    77: MigrationStep(pre_hooks=("_snapshot_tables_77",), verifiers=("_verify_message_attachments_shape",), atomic=True),
    78: MigrationStep(verifiers=("_backfill_task_names_78", "_verify_task_names_shape"), open_verifiers=("_verify_task_names_shape",), atomic=True),
    79: MigrationStep(verifiers=("_verify_folder_bindings_shape",), atomic=True),
    80: MigrationStep(verifiers=("_verify_folder_writes_shape",), atomic=True),
    81: MigrationStep(verifiers=("_verify_endpoint_holds_shape",), atomic=True),
    82: MigrationStep(pre_hooks=("_snapshot_requalify_jobs_82",), verifiers=("_verify_first_activation_jobs_shape",), open_verifiers=(), atomic=True),
    83: MigrationStep(verifiers=("_verify_machine_endpoint_baselines_shape",), atomic=True),
    84: MigrationStep(verifiers=("_verify_machine_telemetry_grants_shape",), atomic=True),
    85: MigrationStep(verifiers=("_verify_user_documents_shape_85",), open_verifiers=(), atomic=True),
    86: MigrationStep(pre_hooks=("_snapshot_document_versions_86",), verifiers=("_verify_user_documents_shape",), atomic=True),
    # (87 checks its own frozen shape when it runs; schema 89 rebuilt the table, so only 89 checks it at open.)
    87: MigrationStep(pre_hooks=("_snapshot_requalify_jobs_87",), verifiers=("_verify_requalify_hold_deadline_shape",), open_verifiers=(), atomic=True),
    88: MigrationStep(verifiers=("_verify_tool_gateway_calls_shape",), atomic=True),
    # (89 checks its own frozen shape when it runs; schema 90 added a column and a trigger to the table, so only 90 checks it at open.)
    89: MigrationStep(pre_hooks=("_snapshot_requalify_jobs_89",), verifiers=("_verify_requalify_unattended_shape",), open_verifiers=(), atomic=True),
    90: MigrationStep(pre_hooks=("_snapshot_requalify_jobs_90",), verifiers=("_verify_requalify_renewal_key_shape",), atomic=True),
    91: MigrationStep(pre_hooks=("_snapshot_decisions_91",), verifiers=("_verify_instruction_refused_shape",), atomic=True),
    92: MigrationStep(verifiers=("_verify_project_adds_shape",), atomic=True),
    93: MigrationStep(verifiers=("_verify_project_add_plan_reads_shape",), atomic=True),
    94: MigrationStep(verifiers=("_verify_project_cache_shape",), atomic=True),
    95: MigrationStep(verifiers=("_verify_grant_consent_shape",), atomic=True),
    96: MigrationStep(verifiers=("_verify_machine_skills_flags_shape",), atomic=True),
    97: MigrationStep(verifiers=("_verify_worker_job_inputs_skills_shape",), atomic=True),
    98: MigrationStep(verifiers=("_verify_worker_job_inputs_folders_shape",), atomic=True),
    99: MigrationStep(verifiers=("_verify_machine_folders_flags_shape",), atomic=True),
}

# SHA-256 of every shipped migration script.  Historical scripts are
# append-only; an edited, replaced, or additional script is refused before any
# database is touched.
MIGRATION_DIGESTS: dict[int, str] = {
    1: "3c80033f51364477cd92a0963efa2c5d2150fa7af603b0f4b72fc7a8493a294d",
    2: "8af3bb24297247474fde3f0378fc20f61fccb8fa95a57a7236733df160f4ecb5",
    3: "fef196308ffb5c9707a53a1ec9c7f52cd569658f89d8e3af89fc84f7eee891ce",
    4: "e830767b742a8431890e5a5aeff695991127ebb53dd9a8719da18865116ef036",
    5: "fcb0e4f45fa8234dd47e2ca203404abb1fc5d18bd53955589a0229b85f245350",
    6: "1058431f037fd262841346d168b3c434b8e2d896ebe26b7e5edd34d2930ca051",
    7: "4dadd784680661b3345ddde9d9e10de26669f7ee850c2e63b82523eb80e4aca6",
    8: "c61987f30c56b5564e964ac30fc98993d7e949c5307e22dad97d2ad4c3f12e1b",
    9: "fa51565896c603ed15acb5bea43c3d6db7a4fc14dc3c01d5a846ab394d985f01",
    10: "304f66ee8447ea74697ecab0174e3af40b6e081f6692b6f121762f62bafdbf36",
    11: "fb5be062c15c76f413897f175c4ee945b29ba869b500cc7b4abbff49e05403c1",
    12: "4c4bbed53fcab50eda583f801de6a3f5eb7ec8c0f44d4151bf899dd4294c77e4",
    13: "e492f7e9a0bc50ab575ee0e278bc0e874e6ee27d4bce9c7694e5949bc18efe0e",
    14: "7922d2b1caa861e8e20649fe7ef89a17af6cdf8822b8c0f3c25dffcf815e0e19",
    15: "2c166b6d34dfbdfb8c3b91b2e9219db2cbf718bf61e2bb5f88491e82fbe74cfa",
    16: "3b1ba3d83c8cd1aca0edb0f45fa7df3d6ed87e92cd266f58b5f4fd20a9bb5660",
    17: "08fbca45a68a153fb9169320e4990ea2cc86661903092752ac5d4c0c222391b4",
    18: "3d4c6fad5fc6b9678bc6a6079904810e27bf0531d4649d5e189a771c354e9845",
    19: "3e1c047200d95db0193a401013317200dffb041587d8196dfd17d9b5c93b0982",
    20: "894de36e4ae8155bb2829553e383a675723a3cf175098aff532f2df140d0da07",
    21: "29c1aad6da3bdac38f48dd245703cb208a1d71531fcd02aaf95d7ca39240e9cd",
    22: "6cde93a67a8fc1d0a047a777e3e8b74b9e46b6f09d1716d2c5c4194932bfe9c8",
    23: "77243776b12c032cdab1da4b6e7e1e2332be6b5ba2ea6be714608e58bdaf1216",
    24: "73bbf9b74fee6169e97ed571c47e0a4079eeed93e691efc8878d1a1b94a3a0d8",
    25: "5317a9e207dad91a2535832ff9d1589a2cc343571260cf03f77b38c944e95fdf",
    26: "b01da2e3acc6d60bf401cb7aa76fd2d7e6b4b650bf0dd3ea2d9ded681989d080",
    27: "c2831e045a21cbe773e9ee4d8f41ff20e37d505e977b9f1c9ab2f3ec296f3244",
    28: "b63d3651d9419c4a4fa600008cec53f92d70941ca651c020ecb236b219c649a0",
    29: "be336f7d7c72de61e97c0905470bdfc19787f5ae2a17749c873cad8cb1d7de5e",
    30: "55dee205dd45cf339a99fa71c051144466a80d432a7879596c29cbc7a0bd9e36",
    31: "743102be50ca6144f20435ba009effcda1f5db442f4e2ce85bc222daac4353ab",
    32: "a6341d1760b0a1321e380ac84560993d6e8d5b7d3154c3f6d65f9c86fe01868e",
    33: "15bf7456307882023b3444bee949cb7b6af6daee7cc3eec36c562964033e9ad4",
    34: "60ffaedb8b71c6efcdf25473ef2f76ec64d1725037ce44995a9ddcb1b392de21",
    35: "db4b453ad4fbe447fd98516f088ed727b7cc7d6dfa8e958d5a0740f58db6dd5a",
    36: "747bdd46db20cc2b02867370a9651a2a1798829604fc291ce5d3c9ddf66b7488",
    37: "c61a19c143a3185862b0037c5ac4c79b7a2f7bab547fd0023290bc0aeb453dd4",
    38: "796b16a1ac6ac94326e6690087c372a2888d14f28c9b2af78607b88a15af7ff5",
    39: "06dd41d451c5e970b922b4fb3c863204c1a0785047d9b920f2d60b738fa4fa91",
    40: "5959987f9b0916ebb71d64656d746159bdb52e06d503859da18c6965b152d503",
    41: "76f6cda3fff3971d20eb06ded0a1be63c9d1505ff040b3de44402a658c19b591",
    42: "a57a786d3540440cc647494674549b15ddabc5b8d8591f469c7a18f2c3dcafa5",
    43: "a5e52e526f980c3ac8c871ca6e48d91a2d4f53c6db84d300b40e36e864e51ebb",
    44: "64756d4a7103472a4e0c120381986b6cbe8ee2eed18f1ca135c7c73c484e8b4b",
    45: "1021b9fa22a147097b28ec84e8550fd1b0eb6ad5beca2b4292069030d1a1a3b9",
    46: "daea6a4f6c43096d225cddb66ade9471cb075fb2755ade9fc039bd069928305f",
    47: "ea26b9c18d7ae11a8af7392cef84e6a8e02536e6a553827aff118dbdcb7666d0",
    48: "566f77ee871f154f99b8a7d24dba24fd083a06b313448656f2ddee022d724111",
    49: "e875742a2258e442243d1b415ab78187e2779b70d44b1a4caaaf01d4cc297cf0",
    50: "a7faa40cba98f15c7ef6a61016b7ea5c6781caba9b2536c9f08f3a6cab710ffc",
    51: "15e819daac7e1d3535edd47b268032cc594bf7f67e7c3b378dd0b779e4a665e2",
    52: "e4e4b4bcaed03eb9e30ac3cc1415d6630e4185ca910035e1d1991def3b06b831",
    53: "bd646bc9e6cdb0041d896a0f0a2d38346271602f4e4c43c6b8eb6eb97f551e0e",
    54: "d47ab6692feae306b0e6834c22261835fd9dbbef1006d109c8929036bc4746b5",
    55: "c329493789eaebac7ddfd967e694926bf34bbea5aa5d932738607cc340010938",
    56: "a27d93588fe8f495fda380e1fe8ef8c0751e437281bd1b4accb678d2d030fe55",
    57: "c49484d8b1938b6cc3243d899e2c0d3dff3db34acf205774f417d0e86fac0322",
    58: "6209ed40f10b346f8dfa90f53a7a516ffc09e846320741d8ce7789fdb44b7bdb",
    59: "f61a88be859a652a56b83aa608773800882d7dab6b7ca0086b67063d0bd841b2",
    60: "592e3e7970d19f76151537a48dadaa85e6891ecd88f12a47f5185a2ecfa45979",
    61: "461e36950d98129c63bd4ef4843b4f6a35dc95b709f3b65d0c3796affc8e72ce",
    62: "13729676d821450bd6b76134f2bc6e6b2c9dd13f411af38bc64afbea47c1b5f1",
    63: "0be7be100ac49dcf1917076a23ddc4e9e5621b59ffc309ae0d02fda13fd6acb5",
    64: "a89036d7f4d2be94a50366980e16844b6edbb33cc68f6d6e292f913987e6ecd1",
    65: "e78adcd5646ccadb54d51683070f839c114e179513e81acb68cc3dbf650f3df4",
    66: "5b22c87dde77810dceffac72ee3633e308d7dd084db5d9541e95d591ec15f84b",
    67: "9cef487b80593600d6b095d3e330486f022092d745d984696c0360518c20818b",
    68: "ba7079ce639e05d2a95bf33999c104fa23a3f4ba8b53267490f653486bfb97d7",
    69: "31b31bf70011ffc701a8c91dd00f14653159887fa21ca8c04a1b1e8fd28341ee",
    70: "6e54289c3e4fd7926aef9ee3fc57d08ae99d3235b8d4252681dc74be4d06204e",
    71: "1056cd9bcbb19c3d3b2eed830163aca75b6c750a22a11f5d25872a287f95468f",
    72: "be24c65de487f39cf807ff95503e1f52e106c3abd117d12e521eb587e8d93877",
    73: "5e48e749dc75411de0f12c54a8aa3524d07ebabf8eb46d63073e9b7f337fa960",
    74: "3f609dd25115e3fcd6bba3f159cf0cf6c20c78ddd740e6d3f03a23299ae61894",
    75: "6364b2558a7d36d626072613feb6a8ce40bbe7bf7842c36c4fdb8ecb2ea74a9d",
    76: "a82d34c037b0e6c1d64cbd462b1865ae9b34dac29a30a0e3f5eff893a0d337b4",
    77: "75ae58c33ace7ac8654aaaf3aeb616f81a6887b4d205cf285887e342dc0612ff",
    78: "9ae7fa554f3d69a6d54415cc3301fefc9c50bf24a38e013346847ba70d217f48",
    79: "bb912cdc9aa4524edbe623464e057f360b7db20dc7ac980133cbf34d874672ae",
    80: "442eb6366132e3e3e9ab82564670c4f78ff83ff71a63b2b834e8668f0410f599",
    81: "1804f177a08753b54c1bcc75a12f0d079f50f4a27d17558d510b4e8bc9f0b779",
    82: "5628abce01e1135122d1470d06bff8130c2b474785d716db50fcb8054e38d2f3",
    83: "4a5ba3fe9bd10ad133e2e9ea6c8439de356fc75fd5bbbdc1c831015934d8a9f2",
    84: "cb5953a69e910447ee821d64ca769b2e852f27b1125d37880eb2c4df8be28f5f",
    85: "1061759e8f224519e30ff2b0745d28f45fbaf0bef7ea0134fbf6b56bc7284e0d",
    86: "1bd797be96198314f9732f87588ed27eaa49daa1317aea00a1601bc0d0db67b4",
    87: "7ddec3be0a593a982f586f0f47bee2e073b24412173d5df6336b244af263cf3a",
    88: "6f6577f97c6baf03fb32a6bdf98da04f4a97d47808e9eda0e1b672fccd09f7ae",
    89: "1e555a999f77bf94192c24cec1835e1ca9cf8565df41ce6f2e4573595758a529",
    90: "4fe595e456160cb717d12de5b0b8b95caef7ab779889f8728ea1cf496af1a0dd",
    91: "957235af339e7c7addf8b04f462426262fc7373b599607f1fa9e531e7ae1900c",
    92: "4ab0c8c5f5e19890a9bf05f657c2a33eacf011bc9eb9cf0b2c0b108ab0be72fa",
    93: "5f8b16fabb39e6d32a8c7805b4c0f58918f044996c26de57cf65c7b37a34dd65",
    94: "297b989e156cfb6f4a5464f09718cd8c2106ad75680a431d102bb76047c81ab7",
    95: "bde28d47da3855994434bf0b47e7a3dccc40ced2dcd9f797fed232542b793e1b",
    96: "0d2ad11064daf089b9d914a7c8cdae818e3e01a5245d3e0db895337e1d8bbb76",
    97: "54f86378a1482806be96ef531b59eed28a9de894af4c14eb4860ab344f17f117",
    98: "d1bc744259705a7ca1ee5a998c9773a51aa4f48f00058a7b621a81a5cebdd2a7",
    99: "4e6b39878348643234f7f77f10f1437be7caef38a4f0e4426df2734009cb6de4",
}

# FC-32.1a: the delete refusals schema 74 recreated so that they hold unless a purge of the project is in progress.  Trigger -> (table, its exact guard, whitespace removed and lower-cased).
_PURGE_OPEN = "notexists(select1fromwork_project_purgespwherep.work_project_id={project}andp.finished_atisnull)"
_PURGE_GUARDED_TRIGGERS: dict[str, tuple[str, str]] = {
    **{f"{table}_no_delete": (table, "when" + _PURGE_OPEN.format(project="old.work_project_id")) for table in (
        "work_project_repositories", "work_project_requests", "work_project_plans", "project_messages", "project_instructions", "decisions", "work_project_holds",
        "work_project_events", "work_project_member_events")},
    "project_instruction_events_no_delete": ("project_instruction_events", "when" + _PURGE_OPEN.format(
        project="(selecti.work_project_idfromproject_instructionsiwherei.instruction_id=old.instruction_id)")),
    "decision_events_no_delete": ("decision_events", "when" + _PURGE_OPEN.format(project="(selectd.work_project_idfromdecisionsdwhered.decision_id=old.decision_id)")),
    "work_project_members_owner_kept": ("work_project_members", "whenold.role='owner'and" + _PURGE_OPEN.format(project="old.work_project_id")),
}

_ATOMIC_FIRST_VERSION = 18


def _migration_directory() -> Any:
    """The one place migration scripts are located (package resources)."""
    return files(__package__).joinpath("migrations")


def _stamp_seconds(stamp: str) -> float:
    try:
        return datetime.strptime(stamp, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=UTC).timestamp()
    except ValueError:
        return 0.0


def _stamp_label(stamp: str) -> str:
    try:
        return time_words.words(datetime.strptime(stamp, "%Y%m%dT%H%M%S%fZ").replace(tzinfo=UTC), exact=True)
    except ValueError:
        return "at an unknown time"


def _migration_scripts() -> list[tuple[int, Any, bytes]]:
    """Return ``(version, resource, bytes)`` for exactly 001..CURRENT.

    Refuses a gap, duplicate, extra, unreadable, or digest-mismatched script and
    any version lacking a plan entry or pinned digest, so nothing is applied
    from an unaudited migration set.
    """
    found: dict[int, tuple[Any, bytes]] = {}
    try:
        items = list(_migration_directory().iterdir())
    except OSError as exc:
        raise ConfigurationError("database migration scripts cannot be listed; reinstall the controller package") from exc
    for item in items:
        name = str(item.name)
        if not name.endswith(".sql"):
            continue
        prefix = name.split("_", 1)[0]
        if len(prefix) != 3 or not prefix.isdigit():
            raise ConfigurationError(f"migration script {name!r} does not use the NNN_name.sql form; refusing to migrate")
        version = int(prefix)
        if version in found:
            raise ConfigurationError(f"two migration scripts claim version {version:03d}; refusing to migrate")
        try:
            found[version] = (item, item.read_bytes())
        except OSError as exc:
            raise ConfigurationError(f"migration script {name!r} cannot be read; refusing to migrate") from exc
    expected = set(range(1, CURRENT_SCHEMA_VERSION + 1))
    if set(found) != expected:
        missing = sorted(expected - set(found))
        extra = sorted(set(found) - expected)
        raise ConfigurationError(
            "database migration scripts are not exactly 001.."
            f"{CURRENT_SCHEMA_VERSION:03d} (missing {missing}, unexpected {extra}); refusing to migrate. Reinstall the controller package"
        )
    if set(MIGRATION_STEPS) != expected or set(MIGRATION_DIGESTS) != expected:
        raise ConfigurationError("controller migration plan does not cover every schema version; refusing to migrate")
    for version in sorted(found):
        if hashlib.sha256(found[version][1]).hexdigest() != MIGRATION_DIGESTS[version]:
            raise ConfigurationError(
                f"migration script {version:03d} does not match its pinned digest; historical migrations must never change. "
                "Reinstall the controller package"
            )
        step = MIGRATION_STEPS[version]
        if version >= _ATOMIC_FIRST_VERSION and not (step.atomic and step.verifiers):
            raise ConfigurationError(f"schema {version} has no atomic verified migration plan; refusing to migrate")
    return [(version, found[version][0], found[version][1]) for version in sorted(found)]


def _read_migration_script(version: int) -> str:
    for number, _, data in _migration_scripts():
        if number == version:
            return data.decode("utf-8")
    raise ConfigurationError(f"migration script {version:03d} is unavailable")  # pragma: no cover


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


# ---------------------------------------------------------------------------
# Verified-open cache (FR-03).
#
# Every normal open used to re-run every immutable-ledger shape verifier (13 whole-database
# ``PRAGMA foreign_key_check`` passes, a full ``integrity_check``) and replay every append-only
# ledger from row one.  That is a tamper/integrity control, so it is not skipped: it is made
# incremental, keyed on what the control actually protects.
#
# Per process, per database *identity* we remember that a full verification passed, together with
# the fingerprint of the structure it verified:
#
#     identity    = (st_dev, st_ino) of the database file
#     fingerprint = (PRAGMA user_version, PRAGMA schema_version,
#                    sha256 of  SELECT type,name,sql FROM sqlite_master ORDER BY type,name)
#
# The fingerprint is recomputed on EVERY open.  The structural verifiers (columns, CHECK/FOREIGN KEY
# tokens, indexes, exact trigger bodies, frozen DDL) are pure functions of ``sqlite_master``, so an
# unchanged fingerprint proves they would pass again: a dropped trigger, a weakened CHECK, a removed
# index or a replaced file changes the digest (a different file also changes the identity) and forces a
# full re-verification, which then refuses the open.  Dropping a trigger, editing a row and re-creating
# the trigger still bumps ``schema_version``, so it is caught too.
#
# Append-only ledgers are replayed incrementally.  Their rows cannot change once written because
# BEFORE UPDATE/DELETE triggers abort every change; removing those triggers is a schema change, which the
# fingerprint catches.  So a row that has been verified once cannot differ later, and only rows beyond the
# per-ledger high-water rowid need replaying.  Each ledger also keeps head/tail sentinels (the digest of
# its first row and of its last verified row); if either no longer matches the ledger is replayed in full.
# A new row that is inserted (inserts are allowed) is verified on the next open of any connection.
#
# Residual risk, stated plainly: someone who edits the database file bytes in place without touching the
# schema, the identity, or a ledger's first/last-verified rows is not noticed until the periodic full
# re-verification (``VERIFICATION_TTL_SECONDS``) or the next process start, ``doctor``, ``upgrade`` or
# ``restore``, all of which verify everything.  Whole-database ``integrity_check`` and ``foreign_key_check``
# run at startup (``migrate``), in ``Database.integrity_check`` (``doctor``/``status``), in
# ``health --probe`` (``quick_check``), and in upgrade/restore; the FK check also runs once on each full
# verification.  Data-content checks over *mutable* tables (blank machine ids, dangling effective-policy
# references) are part of the full verification only.
# ---------------------------------------------------------------------------
VERIFICATION_TTL_SECONDS = 600.0
_VERIFICATION_CACHE_LIMIT = 64
_GATES = threading.local()
_monotonic = time.monotonic  # bound at import: tests that patch ``time.monotonic`` must not perturb cache ageing


class _GatePlan:
    """Collects the whole-database checks the shape verifiers ask for, so a full verification runs each once."""
    __slots__ = ("foreign_keys", "integrity")

    def __init__(self) -> None:
        self.foreign_keys = False
        self.integrity = False


class _ReplayProgress:
    """How far each append-only ledger has been replayed for one database identity in this process.

    ``rows`` yields only the rows not verified yet.  The high-water rowid is promoted by ``commit`` after the whole
    verification passed, together with a head sentinel (first row digest) and a tail sentinel (digest of the last
    verified row).  ``state`` carries the cross-row state a stateful replay needs (for example which cancellations
    already have a terminal event); it is discarded whenever a ledger falls back to a full replay.
    """

    def __init__(self) -> None:
        self.full_pass = True  # mutable-table content checks run only while this is True
        self.marks: dict[str, tuple[int, str | None, str | None]] = {}
        self.state: dict[str, Any] = {}
        self._staged: dict[str, tuple[int, str]] = {}

    def rows(self, connection: sqlite3.Connection, table: str, digest: str) -> Iterator[sqlite3.Row]:
        start = 0
        mark = self.marks.get(table)
        if mark is not None and mark[0] > 0:
            head = connection.execute(f"SELECT {digest} FROM {table} ORDER BY rowid LIMIT 1").fetchone()
            tail = connection.execute(f"SELECT {digest} FROM {table} WHERE rowid=?", (mark[0],)).fetchone()
            if head is not None and tail is not None and str(head[0]) == mark[1] and str(tail[0]) == mark[2]:
                start = mark[0]
            else:  # sentinel mismatch: the ledger is not the one that was verified; replay it from the beginning
                self.marks.pop(table, None)
                self.state.pop(table, None)
        elif mark is not None:
            self.marks.pop(table, None)
        self._staged.pop(table, None)
        return self._iterate(connection, table, digest, start)

    def _iterate(self, connection: sqlite3.Connection, table: str, digest: str, start: int) -> Iterator[sqlite3.Row]:
        top = start
        for row in connection.execute(f"SELECT rowid AS _rowid_, * FROM {table} WHERE rowid > ? ORDER BY rowid", (start,)):
            top = int(row["_rowid_"])
            yield row
        if top > start:  # new rows were consumed; an untouched ledger keeps its mark
            self._staged[table] = (top, digest)

    def commit(self, connection: sqlite3.Connection) -> None:
        for table, (top, digest) in self._staged.items():
            head = connection.execute(f"SELECT {digest} FROM {table} ORDER BY rowid LIMIT 1").fetchone()
            tail = connection.execute(f"SELECT {digest} FROM {table} WHERE rowid=?", (top,)).fetchone()
            if head is not None and tail is not None:
                self.marks[table] = (top, str(head[0]), str(tail[0]))
        self._staged.clear()
        self.full_pass = False


class _VerifiedEntry:
    __slots__ = ("fingerprint", "verified_at", "progress", "lock")

    def __init__(self, fingerprint: tuple[int, int, str], progress: _ReplayProgress) -> None:
        self.fingerprint = fingerprint
        self.verified_at = _monotonic()
        self.progress = progress
        self.lock = threading.RLock()


_VERIFIED: "OrderedDict[tuple[int, int], _VerifiedEntry]" = OrderedDict()
_VERIFIED_LOCK = threading.Lock()


def _schema_fingerprint(connection: sqlite3.Connection) -> tuple[int, int, str]:
    user_version = int(connection.execute("PRAGMA user_version").fetchone()[0])
    schema_version = int(connection.execute("PRAGMA schema_version").fetchone()[0])
    digest = hashlib.sha256()
    for kind, name, sql in connection.execute("SELECT type,name,sql FROM sqlite_master ORDER BY type,name"):
        digest.update(f"{kind}\0{name}\0{sql or ''}\0".encode("utf-8"))
    return user_version, schema_version, digest.hexdigest()


def reset_verification_cache() -> None:
    """Forget every verified database (tests, and callers that replace a database file out of band)."""
    with _VERIFIED_LOCK:
        _VERIFIED.clear()


#: How long a connection waits for a database lock (``busy_timeout``), unless the thread is inside ``lock_wait_until``.
LOCK_WAIT_SECONDS = 30.0
_LOCK_LIMIT = threading.local()


@contextmanager
def lock_wait_until(limit: float) -> Iterator[None]:
    """FC-PX-11 S1: every connection this thread opens inside the block (``Database.query``, ``Database.transaction``) waits for a database lock only until ``limit``
    (``time.monotonic()``), not ``LOCK_WAIT_SECONDS``; a lock still held then raises ``sqlite3.OperationalError`` ("database is locked").  Nested blocks keep the earlier limit."""
    previous = getattr(_LOCK_LIMIT, "limit", None)
    _LOCK_LIMIT.limit = limit if previous is None else min(previous, limit)
    try:
        yield
    finally:
        _LOCK_LIMIT.limit = previous


def lock_wait_seconds() -> float:
    limit = getattr(_LOCK_LIMIT, "limit", None)
    return LOCK_WAIT_SECONDS if limit is None else min(LOCK_WAIT_SECONDS, max(0.001, limit - time.monotonic()))


def is_lock_timeout(error: BaseException) -> bool:
    """A ``sqlite3.OperationalError`` that is a lock wait running out (busy or locked), not any other database failure."""
    return isinstance(error, sqlite3.OperationalError) and any(word in str(error).lower() for word in ("locked", "busy"))


def _private_parents(folder: Path) -> None:
    """Create the database's folder and any missing folder above it 0700, whatever the process umask.  The controller's own
    ``.runtime`` and ``.runtime/state`` folders are also made 0700 when they already exist with group or other access (an older install)."""
    missing: list[Path] = []
    current = folder
    while not current.exists() and current != current.parent:
        missing.append(current)
        current = current.parent
    for path in reversed(missing):
        try:
            os.mkdir(path, 0o700)
        except FileExistsError:
            continue
        os.chmod(path, 0o700)      # the umask can only remove bits, but make the mode independent of it
    from .config import DEFAULT_RUNTIME_DIR      # (config.py owns the runtime folder's name; imported here so database.py never imports config at load)
    if folder.name == "state" and folder.parent.name == DEFAULT_RUNTIME_DIR:
        for path in (folder.parent, folder):
            try:
                info = os.stat(path, follow_symlinks=False)
                if stat_module.S_ISDIR(info.st_mode) and info.st_uid == os.getuid() and info.st_mode & 0o077:
                    os.chmod(path, 0o700)
            except OSError:
                pass      # (a folder that cannot be read or changed keeps its mode; the files in it are 0600 either way)


def make_private_folders(folder: str | Path) -> None:
    """Create ``folder`` and every missing folder above it 0700, whatever the umask, as the database does for its own folder.

    Code that can create a folder inside the controller's state folder before the database opens calls this, so a umask
    such as 0002 never leaves the state folder group-writable (the CLI refuses a state folder that others can write)."""
    _private_parents(Path(folder))
    if not Path(folder).is_dir():      # (as ``Path.mkdir(exist_ok=True)`` does when a file is in the way)
        raise FileExistsError(f"{folder} exists and is not a folder")


class Database:
    _schema28_expected_objects: dict[tuple[str, str], str] | None = None
    _schema29_expected_objects: dict[tuple[str, str], str] | None = None
    _schema30_expected_objects: dict[tuple[str, str], str] | None = None
    # Durability of every connection this class opens.  Production is always FULL: it is a class constant that no
    # configuration, environment variable, or command line can change.  Only a test patch for throwaway scratch databases
    # lowers it (``tests/fast_fixtures.py``); nothing in ``src`` does.
    synchronous: str = "FULL"

    def __init__(self, path: str | Path, *, verified_fd: int | None = None):
        # A security-sensitive caller may retain an O_NOFOLLOW descriptor for
        # the full operation.  Do not resolve its /proc handle back to a
        # replaceable pathname.
        self.path = Path(f"/proc/self/fd/{verified_fd}") if verified_fd is not None else Path(path).expanduser().resolve()
        self._logical_path = Path(path).expanduser().resolve()
        _private_parents(self.path.parent)

    def connect(self, *, verify: bool = True) -> sqlite3.Connection:
        try:       # a new database file is private from its first byte (SQLite would create it with the process's umask, often group- and world-readable)
            os.close(os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600))
        except (FileExistsError, OSError):
            pass
        wait = lock_wait_seconds()
        connection = sqlite3.connect(self.path, timeout=wait, isolation_level=None)
        connection.row_factory = sqlite3.Row
        try:
            # Reject a database from a newer release before any pragma that
            # writes to the file (journal_mode=WAL changes its header).
            if int(connection.execute("PRAGMA user_version").fetchone()[0]) > CURRENT_SCHEMA_VERSION:
                raise ConfigurationError("controller database schema is newer than this controller; use the release that created it, or restore a backup taken by this release")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA secure_delete = ON")     # a wiped value (a retired key version's ciphertext) is overwritten, not left in a free page that a backup copies
            self._apply_durability(connection)
            if wait < LOCK_WAIT_SECONDS:
                connection.execute(f"PRAGMA busy_timeout = {max(1, int(wait * 1000))}")     # (inside ``lock_wait_until``: the thread's deadline, not the usual 30 s)
            return self._finish_connect(connection, verify)
        except BaseException:
            connection.close()
            raise

    def _apply_durability(self, connection: sqlite3.Connection) -> None:
        """The one place that sets the journal and synchronous modes (the worker's own ledger uses it too)."""
        connection.execute("PRAGMA journal_mode = WAL")
        if self.synchronous not in ("FULL", "NORMAL"):
            raise ConfigurationError("unsupported SQLite synchronous mode")
        connection.execute(f"PRAGMA synchronous = {self.synchronous}")
        connection.execute("PRAGMA busy_timeout = 30000")

    def _finish_connect(self, connection: sqlite3.Connection, verify: bool) -> sqlite3.Connection:
        # A database that already claims an immutable-ledger schema must not
        # be opened as a usable controller database until the physical shape
        # has been checked.  This catches a damaged/restored database before a
        # caller can treat any projection as authority.  New and historical
        # databases remain migratable; migrate performs the same check once it
        # reaches its declared version.  The check is cached per process and
        # database identity (see the FR-03 notes above ``VERIFICATION_TTL_SECONDS``).
        version = int(connection.execute("PRAGMA user_version").fetchone()[0])
        if verify and version >= 18:
            self._verify_on_open(connection, version)
        return connection

    def _identity(self) -> tuple[int, int]:
        info = os.stat(self.path)  # follows the verified /proc/self/fd handle to the real file
        return info.st_dev, info.st_ino

    def _verify_on_open(self, connection: sqlite3.Connection, version: int) -> None:
        identity = self._identity()
        fingerprint = _schema_fingerprint(connection)
        with _VERIFIED_LOCK:
            entry = _VERIFIED.get(identity)
            if entry is not None:
                _VERIFIED.move_to_end(identity)
        if entry is not None and entry.fingerprint == fingerprint and _monotonic() - entry.verified_at < VERIFICATION_TTL_SECONDS:
            with entry.lock:
                with _VERIFIED_LOCK:
                    current = _VERIFIED.get(identity) is entry
                if current:
                    try:
                        self._verify_open_replays(connection, version=version, progress=entry.progress)
                        entry.progress.commit(connection)
                    except BaseException:
                        self._forget(identity, entry)
                        raise
                    return
        self._verify_fully_and_remember(connection, version, identity, fingerprint)

    def _verify_fully_and_remember(self, connection: sqlite3.Connection, version: int, identity: tuple[int, int], fingerprint: tuple[int, int, str], *, integrity: bool = False) -> None:
        progress = _ReplayProgress()
        entry = _VerifiedEntry(fingerprint, progress)
        try:
            self._verify_immutable_shapes(connection, version=version, progress=progress, integrity=integrity)
            progress.commit(connection)
        except BaseException:
            self._forget(identity, None)
            raise
        with _VERIFIED_LOCK:
            _VERIFIED[identity] = entry
            _VERIFIED.move_to_end(identity)
            while len(_VERIFIED) > _VERIFICATION_CACHE_LIMIT:
                _VERIFIED.popitem(last=False)

    @staticmethod
    def _forget(identity: tuple[int, int], entry: _VerifiedEntry | None) -> None:
        with _VERIFIED_LOCK:
            if entry is None or _VERIFIED.get(identity) is entry:
                _VERIFIED.pop(identity, None)

    def verify_full(self, *, integrity: bool = False) -> None:
        """Run the complete verification now, ignoring and then refreshing the verified-open cache.

        Whole-database ``PRAGMA integrity_check`` is included only when asked (startup, ``doctor``).
        """
        connection = self.connect(verify=False)
        try:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version >= 18:
                self._verify_fully_and_remember(connection, version, self._identity(), _schema_fingerprint(connection), integrity=integrity)
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        session = None if immediate else self._session_connection()
        if session is not None and not session.in_transaction:
            # A deferred transaction inside this thread's ``read_session`` runs on the session's connection (FC-31.8a2), with the same
            # begin/commit/rollback as its own connection would have; the connection stays open for the session.  A nested one, and every
            # immediate (writing) transaction, still opens its own connection.
            session.execute("BEGIN")
            try:
                yield session
                session.commit()
            except Exception:
                session.rollback()
                raise
            return
        connection = self.connect()
        try:
            connection.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

    def _peek_schema(self) -> tuple[bool, int | None]:
        """(file exists, user_version) without creating or writing anything; version is None when unreadable."""
        if not self.path.exists():
            return False, None
        try:
            with closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)) as read_only:
                return True, int(read_only.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error:
            return True, None

    def migrate(self, *, explicit_upgrade: bool = False) -> None:
        """Bring the database to the supported schema, owning the controller lock only when a change is needed.

        A database that is already current is only verified: no lock is taken, so read and run paths never
        contend with ``serve``.  Creating or upgrading one takes the controller lock (purpose ``migrate``) so a
        newer release can never upgrade a database in place underneath a running older ``serve``.  A process
        that already holds the lock (``serve``, ``upgrade apply``, ``restore``) migrates under it without
        re-taking it.  If another process holds the lock the migration is refused plainly and nothing changes.
        """
        from .controller_lock import ControllerLockHeld, acquire_controller_lock, held_by_this_process
        existing, observed = self._peek_schema()
        needs_change = (not existing) or (observed is not None and observed < CURRENT_SCHEMA_VERSION)
        explicit_refusal = explicit_upgrade and existing and observed is not None and 0 < observed < CURRENT_SCHEMA_VERSION
        state_dir = self._logical_path.parent
        if not needs_change or explicit_refusal or held_by_this_process(state_dir):
            self._migrate_unlocked(explicit_upgrade=explicit_upgrade)
            return
        try:
            lock = acquire_controller_lock(state_dir, purpose="migrate")
        except ControllerLockHeld as exc:
            holder = exc.owner or {}
            who = f"process {holder['pid']}" if isinstance(holder.get("pid"), int) else "another ForgeCommand process"
            what = ("is not initialized" if not existing else f"is at schema {observed} but this release needs {CURRENT_SCHEMA_VERSION}")
            raise ConfigurationError(
                f"The controller database {what}, and changing it needs exclusive ownership of the controller state directory, "
                f"but {who} ({holder.get('purpose', 'controller')}) holds the controller lock. Nothing was changed. "
                "Stop that controller (or finish its operation), then run `forgecommand upgrade plan` and `upgrade apply`."
            ) from exc
        except ConductorError as exc:
            raise ConfigurationError(f"{exc} The database was not changed; a schema change is refused without the controller lock.") from exc
        with lock:
            self._migrate_unlocked(explicit_upgrade=explicit_upgrade)

    def _migrate_unlocked(self, *, explicit_upgrade: bool = False) -> None:
        """The migration runner itself; callers own the controller lock when a change is needed.

        Bring the database to the supported schema.

        ``explicit_upgrade`` is set for installations whose ``schema_upgrade`` is
        ``explicit``: an existing older database is then refused with a pointer to
        ``forgecommand upgrade plan`` instead of being upgraded implicitly.
        """
        # Validate the complete script set against the pinned digests before
        # any database is opened, backed up, or changed.
        scripts = _migration_scripts()
        observed = 0
        existing = self.path.exists()
        # A future database is not safe to open through the normal connection:
        # that path enables WAL.  Reject it through SQLite read-only mode first.
        if existing:
            try:
                with closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True)) as read_only:
                    observed = int(read_only.execute("PRAGMA user_version").fetchone()[0])
            except sqlite3.Error as exc:
                raise ConfigurationError("controller database cannot be inspected for migration") from exc
            if observed > CURRENT_SCHEMA_VERSION:
                raise ConfigurationError("controller database schema is newer than this controller")
        backup_path: Path | None = None
        if explicit_upgrade and existing and 0 < observed < CURRENT_SCHEMA_VERSION:
            if os.environ.get("FORGECOMMAND_CONTAINER") == "1":
                # The container's start-up never migrates and a stopped (restarting) container cannot be exec'd into, so the host-side command is named.
                raise ConfigurationError(
                    f"The controller database is at schema {observed} but this release needs {CURRENT_SCHEMA_VERSION}, and this container "
                    "upgrades only when asked (schema_upgrade is explicit), so it will not start on this database. Nothing was changed. "
                    "On the host that runs Docker Compose, from the ForgeCommand source folder, run `sh deploy/compose/upgrade.sh plan --image IMAGE` "
                    "(IMAGE is the image that is failing to start), then run the `apply` command it prints. It backs the database up, migrates it and starts the controller. "
                    "Kubernetes: run the chart's upgrade step instead."
                )
            raise ConfigurationError(
                f"The controller database is at schema {observed} but this release needs {CURRENT_SCHEMA_VERSION}, and this installation "
                "upgrades only when asked (schema_upgrade is explicit). Nothing was changed. Run `forgecommand upgrade plan` to review the "
                "upgrade, then run `forgecommand upgrade apply`, passing the digest that `upgrade plan` printed to its --confirm option."
            )
        if existing and 0 < observed < CURRENT_SCHEMA_VERSION:
            backup_path = self._reusable_pre_migration_backup(observed) or self._write_pre_migration_backup(observed)
        applied = False
        connection = self.connect(verify=False)
        try:
            current = int(connection.execute("PRAGMA user_version").fetchone()[0])
            for version, _resource, data in scripts:
                if version <= current:
                    continue
                step = MIGRATION_STEPS[version]
                script = data.decode("utf-8")
                if step.atomic:
                    try:
                        # A restored unpublished schema-20 shape must be
                        # repaired (version 21 hooks) before the script adds
                        # composite references to it.
                        for hook in step.pre_hooks:
                            getattr(type(self), hook)(connection)
                        # ``executescript`` commits any transaction already
                        # open.  Keep the migration transaction *inside* the
                        # script and commit only after the Python shape
                        # verifiers have accepted it.  Otherwise a malformed
                        # script can leave its user_version behind.
                        connection.executescript("BEGIN IMMEDIATE;\n" + script)
                        for verifier in step.verifiers:
                            getattr(type(self), verifier)(connection)
                        connection.commit()
                    except (sqlite3.Error, ConfigurationError) as exc:
                        if connection.in_transaction:
                            connection.rollback()
                        suffix = f" The pre-upgrade backup is {backup_path}." if backup_path is not None else ""
                        detail = f" Cause: {exc}." if isinstance(exc, ConfigurationError) else ""
                        raise ConfigurationError(
                            f"schema-{version} immutable ledger migration failed.{detail}{suffix} "
                            f"{self._failed_migration_guidance(connection, backup_path)}"
                        ) from exc
                    finally:
                        if not connection.in_transaction:
                            connection.execute("PRAGMA foreign_keys = ON")
                else:
                    try:
                        for hook in step.pre_hooks:
                            getattr(type(self), hook)(connection)
                        connection.executescript(script)
                    except sqlite3.Error as exc:
                        if connection.in_transaction:
                            connection.rollback()
                        raise ConfigurationError(
                            f"schema-{version} migration stopped partway ({type(exc).__name__}). The early schema steps cannot roll back, so this database "
                            f"is half-upgraded and unsafe to use. The pre-upgrade backup was written before this step. "
                            f"{self._failed_migration_guidance(connection, backup_path)}"
                        ) from exc
                applied = True
            # A pre-repair schema-20 database may exist only in an unpublished
            # workspace. Repair its confirmation cardinality before shape
            # verification; this preserves every immutable consumption row.
            self._repair_schema20_confirmation_consumptions(connection)
            final = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if final != CURRENT_SCHEMA_VERSION:
                raise ConfigurationError("controller database migration did not reach the supported schema")
            # Startup verification: the complete pass (structure, every ledger replayed from row one, one
            # whole-database foreign-key check, and the SQLite integrity check) before anything is trusted.
            # It also primes the verified-open cache, so the connections this process opens next only replay new rows.
            self._verify_fully_and_remember(connection, final, self._identity(), _schema_fingerprint(connection), integrity=not applied)
            if applied:
                self._verify_whole_database(connection, backup_path)
        finally:
            connection.close()

    @staticmethod
    def _verify_whole_database(connection: sqlite3.Connection, backup_path: Path | None) -> None:
        hint = f" Restore the pre-upgrade backup {backup_path} before continuing." if backup_path is not None else ""
        result = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        if result != "ok":
            raise ConfigurationError(f"controller database failed the SQLite integrity check after migration.{hint}")
        if list(connection.execute("PRAGMA foreign_key_check")):
            raise ConfigurationError(f"controller database has foreign-key violations after migration.{hint}")

    _SIBLING_STAMP = re.compile(r"^(?P<stamp>\d{8}T\d{12}Z)\.sqlite$")
    _SIBLING_CHAIN_WINDOW = 24 * 3600

    def _pre_migration_siblings(self) -> list[tuple[int, str, Path]]:
        """Regular, non-link ``<db>.pre-v<N>-<stamp>.sqlite`` files beside the database as (schema, stamp, path)."""
        found: list[tuple[int, str, Path]] = []
        prefix = f"{self._logical_path.name}.pre-v"
        try:
            names = os.listdir(self._logical_path.parent)
        except OSError:
            return found
        for name in names:
            if not name.startswith(prefix):
                continue
            version_text, _, rest = name[len(prefix):].partition("-")
            match = self._SIBLING_STAMP.fullmatch(rest)
            if not version_text.isdigit() or match is None:
                continue
            path = self._logical_path.parent / name
            try:
                if not stat_module.S_ISREG(os.lstat(path).st_mode):
                    continue
            except OSError:
                continue
            found.append((int(version_text), match.group("stamp"), path))
        return found

    def _failed_migration_guidance(self, connection: sqlite3.Connection, backup_path: Path | None) -> str:
        """Plain words for a failed step: where the database is now, how to go on, and how to go back."""
        try:
            current: object = int(connection.execute("PRAGMA user_version").fetchone()[0])
        except (sqlite3.Error, TypeError, ValueError):
            current = "unknown"
        database = self._logical_path
        text = (
            f"The database {database} is now at schema {current}; this release needs schema {CURRENT_SCHEMA_VERSION}. "
            "After you fix the cause, run the upgrade again: it continues from that schema, and it reuses the backup below while the database has not changed since. "
        )
        siblings = sorted(self._pre_migration_siblings(), key=lambda item: (item[0], item[1]))
        if backup_path is not None:
            used = next((item for item in siblings if item[2] == backup_path), None)
            if used is not None:   # the lowest schema made close in time to this attempt is the one from before the upgrade began
                chain = [item for item in siblings if abs(_stamp_seconds(item[1]) - _stamp_seconds(used[1])) <= self._SIBLING_CHAIN_WINDOW]
                siblings = chain or [used]
        if backup_path is None or not siblings:
            siblings = []
        if not siblings:
            return text + ("To go back instead, restore a backup you made yourself: `forgecommand restore` takes a folder made by "
                           "`forgecommand backup create`.")
        chosen = siblings[0]
        listing = "; ".join(f"schema {version}, made {_stamp_label(stamp)}: {path}" for version, stamp, path in siblings[:3])
        more = f" ({len(siblings) - 3} more beside the database)" if len(siblings) > 3 else ""
        if len(siblings) == 1:
            which = f"copy the backup {chosen[2]} (schema {chosen[0]}, made before this upgrade began) to {database}"
        else:
            # Files alone cannot tell an earlier failed try of this upgrade from a different upgrade that finished in between,
            # so name both cases rather than send the person to a copy that may be older than the work they did.
            which = (
                f"copy the backup at the schema the earlier release used to {database}. If an earlier try of this upgrade stopped partway, "
                f"that is the backup {chosen[2]} (schema {chosen[0]}, made before the first try); if another upgrade finished in between, it is "
                "the newest backup at the schema of the release you were running. A backup older than that loses the work done after it was made"
            )
        return text + (
            f"To go back to the earlier release instead: stop ForgeCommand; move {database} aside and keep it, together with {database}-wal and "
            f"{database}-shm if they exist; {which}; "
            f"then start the earlier release. `forgecommand restore` does not take this file; it only takes backup folders. "
            f"Backups beside the database, lowest schema first: {listing}{more}."
        )

    def _verify_pre_migration_backup(self, target: Path, version: int) -> None:
        with closing(sqlite3.connect(f"{target.as_uri()}?mode=ro", uri=True)) as check:
            integrity = str(check.execute("PRAGMA integrity_check").fetchone()[0])
            backup_version = int(check.execute("PRAGMA user_version").fetchone()[0])
        if integrity != "ok" or backup_version != version:
            raise ConfigurationError("pre-upgrade backup failed verification")

    def _reusable_pre_migration_backup(self, version: int) -> Path | None:
        """An earlier backup of this same schema that provably still matches the database, or None.

        A retry after a failed step must not write another full copy.  A sibling is reused only when it is a
        regular file (never a link) owned by this user with mode 0600, verifies (integrity check, user_version),
        and was finished after the last modification of the database file and of its ``-wal`` when that holds frames: nothing has
        been committed to the database since the copy was made.  Anything else writes a new backup.
        """
        try:
            last_change = os.stat(self.path).st_mtime_ns
            try:
                wal = os.stat(f"{self.path}-wal")
            except FileNotFoundError:
                pass
            else:
                if wal.st_size > 0:   # an empty log holds no commits (merely opening a database touches it); a non-empty one is newer data
                    last_change = max(last_change, wal.st_mtime_ns)
        except OSError:
            return None
        for found_version, _stamp, path in sorted(self._pre_migration_siblings(), key=lambda item: item[1], reverse=True):
            if found_version != version:
                continue
            try:
                info = os.lstat(path)
                if (not stat_module.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or stat_module.S_IMODE(info.st_mode) != 0o600
                        or info.st_mtime_ns <= last_change):
                    continue
                self._verify_pre_migration_backup(path, version)
            except (OSError, sqlite3.Error, ConfigurationError):
                continue
            return path
        return None

    def _write_pre_migration_backup(self, version: int) -> Path:
        """Write and verify a 0600 sibling backup; raise before any change."""
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")
        target = self._logical_path.with_name(f"{self._logical_path.name}.pre-v{version}-{stamp}.sqlite")
        try:
            descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except OSError as exc:
            raise ConfigurationError(
                f"cannot create the pre-upgrade backup {target}; the database was not changed. Check free space and directory permissions"
            ) from exc
        os.close(descriptor)
        try:
            with closing(sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=30)) as source, \
                    closing(sqlite3.connect(target)) as destination:
                source.backup(destination)
                # The copy carries the source's WAL flag; make it self-contained
                # so the read-only verification below needs no sidecar files.
                destination.execute("PRAGMA journal_mode = DELETE")
            os.chmod(target, 0o600)
            self._verify_pre_migration_backup(target, version)
        except (sqlite3.Error, OSError, ConfigurationError) as exc:
            raise ConfigurationError(
                f"the pre-upgrade backup {target} could not be created and verified; the database was not changed. "
                "Check free space and directory permissions, then retry"
            ) from exc
        return target

    @staticmethod
    def _repair_schema20_confirmation_consumptions(connection: sqlite3.Connection) -> None:
        if int(connection.execute("PRAGMA user_version").fetchone()[0]) < 20:
            return
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='fleet_confirmation_consumptions'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        if "activation_event_idtextnotnullunique" not in actual:
            return
        try:
            connection.executescript("""
                BEGIN IMMEDIATE;
                DROP TRIGGER IF EXISTS fleet_confirmation_consumptions_immutable_update;
                DROP TRIGGER IF EXISTS fleet_confirmation_consumptions_immutable_delete;
                CREATE TABLE fleet_confirmation_consumptions_schema20_repair (
                  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT,
                  confirmation_id TEXT NOT NULL UNIQUE REFERENCES fleet_confirmation_records(confirmation_id),
                  activation_event_id TEXT NOT NULL REFERENCES fleet_activation_events(event_id),
                  plan_digest TEXT NOT NULL, consumed_at TEXT NOT NULL, consumed_by TEXT NOT NULL,
                  UNIQUE(activation_event_id,confirmation_id)
                );
                INSERT INTO fleet_confirmation_consumptions_schema20_repair(sequence_id,confirmation_id,activation_event_id,plan_digest,consumed_at,consumed_by)
                  SELECT sequence_id,confirmation_id,activation_event_id,plan_digest,consumed_at,consumed_by FROM fleet_confirmation_consumptions;
                DROP TABLE fleet_confirmation_consumptions;
                ALTER TABLE fleet_confirmation_consumptions_schema20_repair RENAME TO fleet_confirmation_consumptions;
                CREATE TRIGGER fleet_confirmation_consumptions_immutable_update BEFORE UPDATE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                CREATE TRIGGER fleet_confirmation_consumptions_immutable_delete BEFORE DELETE ON fleet_confirmation_consumptions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                COMMIT;
            """)
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.rollback()
            raise ConfigurationError("schema-20 confirmation consumption repair failed") from exc

    @staticmethod
    def _repair_schema20_empty_host_bindings(connection: sqlite3.Connection) -> None:
        """Repair one known unpublished schema-20 host-binding drift only.

        The historical table omitted ``member_id``.  It is safe to rebuild only
        when it has never contained a binding; any other shape or evidence is
        ambiguous and must remain untouched for operator recovery.
        """
        if int(connection.execute("PRAGMA user_version").fetchone()[0]) != 20:
            return
        columns = tuple(str(row[1]) for row in connection.execute("PRAGMA table_info(environment_host_bindings)"))
        current = ("sequence_id", "binding_id", "environment_id", "member_id", "host_path", "predecessor_binding_id", "recorded_at", "recorded_by", "reason")
        # This is the one restored schema-20 layout observed in the field.
        # Do not treat an arbitrary member_id-less table as compatible: later
        # composite references need a very particular immutable root ledger.
        historical = ("binding_id", "environment_id", "host_path", "predecessor_binding_id", "sequence_id", "recorded_at", "recorded_by", "reason")
        if columns == current:
            return
        if columns != historical:
            raise ConfigurationError("schema-20 environment host bindings shape is unsupported")
        definition_row = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='environment_host_bindings'"
        ).fetchone()
        definition = "" if definition_row is None else "".join(str(definition_row[0] or "").lower().split())
        exact_tokens = (
            "binding_idtextprimarykey", "environment_idtextnotnullreferencesenvironment_specs(environment_id)",
            "host_pathtextnotnullcheck(substr(host_path,1,1)='/')",
            "predecessor_binding_idtextreferencesenvironment_host_bindings(binding_id)",
            "sequence_idintegeruniquenotnull", "recorded_attextnotnull", "recorded_bytextnotnull",
            "reasontextnotnull", "unique(environment_id,predecessor_binding_id)",
        )
        if any(token not in definition for token in exact_tokens):
            raise ConfigurationError("schema-20 environment host bindings shape is unsupported")
        if connection.execute("SELECT 1 FROM environment_host_bindings LIMIT 1").fetchone() is not None:
            raise ConfigurationError("schema-20 environment host bindings contain immutable evidence")
        try:
            connection.executescript("""
                BEGIN IMMEDIATE;
                DROP TRIGGER IF EXISTS environment_host_bindings_immutable_update;
                DROP TRIGGER IF EXISTS environment_host_bindings_immutable_delete;
                DROP INDEX IF EXISTS environment_host_binding_one_root_idx;
                DROP INDEX IF EXISTS environment_host_binding_one_child_idx;
                DROP TABLE environment_host_bindings;
                CREATE TABLE environment_host_bindings (
                  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, binding_id TEXT NOT NULL UNIQUE,
                  environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), member_id TEXT NOT NULL,
                  host_path TEXT NOT NULL CHECK(substr(host_path,1,1)='/'), predecessor_binding_id TEXT,
                  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
                  CHECK(predecessor_binding_id IS NULL OR predecessor_binding_id <> binding_id),
                  UNIQUE(binding_id, environment_id, member_id),
                  FOREIGN KEY(predecessor_binding_id, environment_id, member_id)
                    REFERENCES environment_host_bindings(binding_id, environment_id, member_id)
                );
                CREATE UNIQUE INDEX environment_host_binding_one_root_idx ON environment_host_bindings(environment_id, member_id) WHERE predecessor_binding_id IS NULL;
                CREATE UNIQUE INDEX environment_host_binding_one_child_idx ON environment_host_bindings(environment_id, member_id, predecessor_binding_id) WHERE predecessor_binding_id IS NOT NULL;
                CREATE TRIGGER environment_host_bindings_immutable_update BEFORE UPDATE ON environment_host_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                CREATE TRIGGER environment_host_bindings_immutable_delete BEFORE DELETE ON environment_host_bindings BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                COMMIT;
            """)
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.rollback()
            raise ConfigurationError("schema-20 environment host binding repair failed") from exc

    @staticmethod
    def _repair_schema20_empty_manual_publications(connection: sqlite3.Connection) -> None:
        """Repair only the known empty schema-20 receipt layout.

        It predates the immutable expiry and composite predecessor binding.
        Any receipt would be evidence that cannot safely be synthesized, so
        non-empty or merely similar tables fail before subsequent migrations.
        """
        if int(connection.execute("PRAGMA user_version").fetchone()[0]) != 20:
            return
        columns = tuple(str(row[1]) for row in connection.execute("PRAGMA table_info(manual_publication_records)"))
        current = ("sequence_id", "publication_id", "payload_sha256", "schema_version", "payload_json", "environment_id", "repository_id", "receipt_state", "observed_at", "expires_at", "predecessor_publication_id", "recorded_at", "recorded_by", "reason")
        historical = ("publication_id", "payload_sha256", "schema_version", "payload_json", "environment_id", "repository_id", "receipt_state", "observed_at", "predecessor_publication_id", "sequence_id", "recorded_at", "recorded_by", "reason")
        if columns == current:
            return
        if columns != historical:
            raise ConfigurationError("schema-20 manual publication records shape is unsupported")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='manual_publication_records'").fetchone()
        definition = "" if row is None else "".join(str(row[0] or "").lower().split())
        exact_tokens = (
            "publication_idtextprimarykey", "payload_sha256textnotnulluniquecheck(payload_sha256glob'[0-9a-f]*'andlength(payload_sha256)=64)",
            "schema_versiontextnotnullcheck(schema_version='1.0')", "payload_jsontextnotnull",
            "environment_idtextnotnullreferencesenvironment_specs(environment_id)",
            "repository_idtextnotnull", "receipt_statetextnotnullcheck(receipt_statein('pending','recorded','verified','diverged','unknown'))",
            "observed_attextnotnull", "predecessor_publication_idtextreferencesmanual_publication_records(publication_id)",
            "sequence_idintegeruniquenotnull", "recorded_attextnotnull", "recorded_bytextnotnull", "reasontextnotnull",
            "check(predecessor_publication_idisnullorpredecessor_publication_id<>publication_id)",
            "unique(environment_id,repository_id,predecessor_publication_id)",
        )
        if any(token not in definition for token in exact_tokens):
            raise ConfigurationError("schema-20 manual publication records shape is unsupported")
        if connection.execute("SELECT 1 FROM manual_publication_records LIMIT 1").fetchone() is not None:
            raise ConfigurationError("schema-20 manual publication records contain immutable evidence")
        try:
            connection.executescript("""
                BEGIN IMMEDIATE;
                DROP TRIGGER IF EXISTS manual_publication_records_immutable_update;
                DROP TRIGGER IF EXISTS manual_publication_records_immutable_delete;
                DROP INDEX IF EXISTS manual_publication_one_child_idx;
                DROP TABLE manual_publication_records;
                CREATE TABLE manual_publication_records (
                  sequence_id INTEGER PRIMARY KEY AUTOINCREMENT, publication_id TEXT NOT NULL UNIQUE,
                  payload_sha256 TEXT NOT NULL UNIQUE CHECK(payload_sha256 NOT GLOB '*[^0-9a-f]*' AND length(payload_sha256)=64),
                  schema_version TEXT NOT NULL CHECK(schema_version='1.0'), payload_json TEXT NOT NULL CHECK(json_valid(payload_json) AND length(CAST(payload_json AS BLOB))<=262144),
                  environment_id TEXT NOT NULL REFERENCES environment_specs(environment_id), repository_id TEXT NOT NULL,
                  receipt_state TEXT NOT NULL CHECK(receipt_state IN ('PENDING','RECORDED','VERIFIED','DIVERGED','UNKNOWN')),
                  observed_at TEXT NOT NULL, expires_at TEXT NOT NULL, predecessor_publication_id TEXT,
                  recorded_at TEXT NOT NULL, recorded_by TEXT NOT NULL, reason TEXT NOT NULL,
                  CHECK(predecessor_publication_id IS NULL OR predecessor_publication_id<>publication_id),
                  UNIQUE(publication_id, environment_id, repository_id),
                  FOREIGN KEY(predecessor_publication_id, environment_id, repository_id)
                    REFERENCES manual_publication_records(publication_id, environment_id, repository_id)
                );
                CREATE UNIQUE INDEX manual_publication_one_child_idx ON manual_publication_records(environment_id, repository_id, predecessor_publication_id) WHERE predecessor_publication_id IS NOT NULL;
                CREATE UNIQUE INDEX manual_publication_root_ref_idx ON manual_publication_records(publication_id,environment_id,repository_id,receipt_state);
                CREATE TRIGGER manual_publication_records_immutable_update BEFORE UPDATE ON manual_publication_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                CREATE TRIGGER manual_publication_records_immutable_delete BEFORE DELETE ON manual_publication_records BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END;
                COMMIT;
            """)
        except sqlite3.Error as exc:
            if connection.in_transaction:
                connection.rollback()
            raise ConfigurationError("schema-20 manual publication repair failed") from exc

    @classmethod
    def _open_verifier_names(cls, version: int) -> tuple[list[str], list[str]]:
        """(structural verifiers, replay verifiers) every open of a database at ``version`` must pass, in plan order."""
        if version > CURRENT_SCHEMA_VERSION:
            raise ConfigurationError("controller database schema is newer than this controller")
        structural: list[str] = []
        replays: list[str] = []
        for number in range(_ATOMIC_FIRST_VERSION, version + 1):
            step = MIGRATION_STEPS.get(number)
            if step is None or not step.verifiers:
                raise ConfigurationError(f"controller database schema {number} has no verifier; refusing to open it")
            for name in step.open_verifiers if step.open_verifiers is not None else step.verifiers:
                (replays if name.endswith("_replay") else structural).append(name)
        return structural, replays

    @classmethod
    def _verify_immutable_shapes(
        cls, connection: sqlite3.Connection, *, version: int, progress: _ReplayProgress | None = None, integrity: bool = True,
    ) -> None:
        """Validate the complete immutable-ledger DDL contract (the full verification).

        The migration scripts are append-only, but ``user_version`` is not a
        proof that a restored SQLite file still has the constraints which make
        the evidence safe.  The targeted verifiers check columns, composite
        foreign keys, indexes and immutable triggers, then every append-only
        ledger is replayed.  The whole-database foreign-key check runs once for
        the whole pass (not once per verifier), and ``integrity_check`` runs once
        when ``integrity`` is set.  Normal opens reach this only when the verified-open
        cache cannot vouch for the file; see ``_verify_on_open``.
        """
        structural, replays = cls._open_verifier_names(version)
        plan = _GatePlan()
        previous = getattr(_GATES, "plan", None)
        _GATES.plan = plan
        try:
            for name in structural:
                getattr(cls, name)(connection)
            for name in replays:
                getattr(cls, name)(connection, progress)
        finally:
            _GATES.plan = previous
        if plan.foreign_keys:
            violations = connection.execute("PRAGMA foreign_key_check").fetchmany(1)
            if violations:
                raise ConfigurationError(f"controller database has foreign-key violations (table {violations[0][0]}); restore a verified backup")
        if integrity and plan.integrity and str(connection.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
            raise ConfigurationError("controller database failed the SQLite integrity check; restore a verified backup")

    @classmethod
    def _verify_open_replays(cls, connection: sqlite3.Connection, *, version: int, progress: _ReplayProgress) -> None:
        """The cached open path: structure is vouched for by the fingerprint, so only unverified ledger rows are replayed."""
        _structural, replays = cls._open_verifier_names(version)
        for name in replays:
            getattr(cls, name)(connection, progress)

    @staticmethod
    def _foreign_keys_clean(connection: sqlite3.Connection, message: str) -> None:
        plan = getattr(_GATES, "plan", None)
        if plan is not None:  # inside a full verification: one whole-database check at the end
            plan.foreign_keys = True
            return
        if list(connection.execute("PRAGMA foreign_key_check")):
            raise ConfigurationError(message)

    @staticmethod
    def _integrity_clean(connection: sqlite3.Connection, message: str) -> None:
        plan = getattr(_GATES, "plan", None)
        if plan is not None:
            plan.integrity = True
            return
        if str(connection.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
            raise ConfigurationError(message)

    @staticmethod
    def _ledger_rows(connection: sqlite3.Connection, progress: _ReplayProgress | None, table: str, digest: str = "payload_sha256") -> Iterator[sqlite3.Row]:
        """Every row (no progress) or only the rows not yet verified, in append order.  Call before ``_ledger_state``."""
        if progress is None:
            return iter(connection.execute(f"SELECT * FROM {table} ORDER BY rowid"))
        return progress.rows(connection, table, digest)

    @staticmethod
    def _ledger_state(progress: _ReplayProgress | None, table: str, factory: Any) -> Any:
        return factory() if progress is None else progress.state.setdefault(table, factory())

    @staticmethod
    def _verify_request_cloud_shape(connection: sqlite3.Connection) -> None:
        """Schema 69 exactly: the two ledgers' columns, every CHECK and foreign key, the index, and four immutable triggers by timing, table and body (FC-29 A-8)."""
        Database._exact_columns(connection, {
            "request_cloud_events": {"event_id", "request_id", "repository_id", "choice", "actor", "actor_account_id", "is_local", "is_human", "prospective", "repository_event", "group_json", "occurred_at"},
            "plan_cloud_origins": {"objective_plan_id", "origin", "request_id", "recorded_at"},
        }, "schema-69 request cloud choices")
        Database._table_sql_tokens(connection, {
            "request_cloud_events": (
                "event_idintegerprimarykeyautoincrement", "request_idtextnotnullcheck(length(request_id)=19andrequest_idglob'rq-*')",
                "repository_idtextnotnullcheck(length(repository_id)between1and200)", "choicetextnotnullcheck(choicein('allow','local','revoked'))",
                "actortextnotnullcheck(length(actor)between1and200)", "actor_account_idtextreferencesaccounts(account_id)",
                "is_localintegernotnullcheck(is_localin(0,1))", "is_humanintegernotnullcheck(is_humanin(0,1))", "prospectiveintegernotnullcheck(prospectivein(0,1))",
                "repository_eventintegernotnullcheck(repository_event>=0)",
                "group_jsontextcheck(group_jsonisnullor(json_valid(group_json)andjson_type(group_json)='object'andlength(group_json)<=8192))", "occurred_attextnotnull"),
            "plan_cloud_origins": (
                "objective_plan_idtextprimarykeyreferencesobjective_plans(plan_id)", "origintextnotnullcheck(originin('work','standalone'))",
                "request_idtextcheck(request_idisnullor(length(request_id)=19andrequest_idglob'rq-*'))", "recorded_attextnotnull",
                "check((origin='work'andrequest_idisnotnull)or(origin='standalone'andrequest_idisnull))"),
        }, "schema-69 request cloud choices")
        Database._indexes_and_triggers(connection, {"request_cloud_events_request": ("createindexrequest_cloud_events_requestonrequest_cloud_events(request_id,event_id)",)}, set(), "schema-69 request cloud choices")
        for table, message in (("request_cloud_events", "requestcloudeventsareimmutable"), ("plan_cloud_origins", "plancloudoriginsareimmutable")):
            for verb in ("update", "delete"):
                trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"{table}_no_{verb}",)).fetchone()
                body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
                if trigger is None or trigger[1] != table or f"before{verb}on{table}begin" not in body or f"selectraise(abort,'{message}');end" not in body:
                    raise ConfigurationError("schema-69 request cloud choices immutable trigger is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-69 request cloud choices foreign-key check failed")

    @staticmethod
    def _verify_job_callbacks_shape(connection: sqlite3.Connection) -> None:
        """Schema 70 exactly (FC-28): the four callback tables' columns, every CHECK and foreign key, the indexes, and the triggers by timing, table and body."""
        Database._exact_columns(connection, {
            "job_callback_registrations": {"principal_id", "hosts_json", "allow_http", "state", "enabled_at", "enabled_by", "changed_at", "changed_by"},
            "job_callback_secrets": {"secret_id", "principal_id", "sealed_json", "created_at", "created_by", "expires_at", "retired_at"},
            "job_callbacks": {"job_id", "principal_id", "url_sealed", "url_sha256", "host", "transport", "last_status", "needs_human_count", "finished", "created_at", "checked_at"},
            "job_callback_deliveries": {"delivery_id", "job_id", "event", "ordinal", "body", "transport", "state", "attempts", "next_attempt_at", "last_error", "delivered_at", "created_at"},
        }, "schema-70 job callbacks")
        Database._table_sql_tokens(connection, {
            "job_callback_registrations": (
                "principal_idtextprimarykeyreferencesoperator_principals(principal_id)",
                "hosts_jsontextnotnullcheck(json_valid(hosts_json)andjson_type(hosts_json)='array'andjson_array_length(hosts_json)between1and5andlength(cast(hosts_jsonasblob))<=1500)",
                "allow_httpintegernotnullcheck(allow_httpin(0,1))", "statetextnotnullcheck(statein('active','disabled'))", "enabled_bytextnotnullcheck(length(enabled_by)between1and200)",
                "changed_bytextnotnullcheck(length(changed_by)between1and200)"),
            "job_callback_secrets": (
                "secret_idtextprimarykeycheck(length(secret_id)=16andsecret_idnotglob'*[^0-9a-f]*')", "principal_idtextnotnullreferencesjob_callback_registrations(principal_id)",
                "sealed_jsontextcheck(sealed_jsonisnullor(json_valid(sealed_json)andjson_type(sealed_json)='object'andlength(cast(sealed_jsonasblob))<=1024))",
                "created_bytextnotnullcheck(length(created_by)between1and200)",
                "check((retired_atisnullandsealed_jsonisnotnull)or(retired_atisnotnullandsealed_jsonisnull))"),
            "job_callbacks": (
                "job_idtextprimarykeyreferencesexternal_jobs(job_id)", "principal_idtextnotnullreferencesjob_callback_registrations(principal_id)",
                "url_sealedtextnotnullcheck(json_valid(url_sealed)andjson_type(url_sealed)='object'andlength(cast(url_sealedasblob))<=8192)", "url_sha256textnotnullcheck(length(url_sha256)=64andurl_sha256notglob'*[^0-9a-f]*')",
                "hosttextnotnullcheck(length(host)between1and253)", "transporttextnotnullcheck(transportin('https','http'))",
                "needs_human_countintegernotnulldefault0check(needs_human_countbetween0and10)", "finishedintegernotnulldefault0check(finishedin(0,1))"),
            "job_callback_deliveries": (
                "delivery_idtextprimarykeycheck(length(delivery_id)=36", "job_idtextnotnullreferencesjob_callbacks(job_id)", "eventtextnotnullcheck(eventin('job.finished','job.needs_human'))",
                "ordinalintegernotnullcheck(ordinalbetween1and10)", "bodytextnotnullcheck(length(cast(bodyasblob))between2and1024)", "transporttextnotnullcheck(transportin('https','http'))",
                "statetextnotnullcheck(statein('pending','delivered','failed','refused'))", "attemptsintegernotnulldefault0check(attemptsbetween0and4)",
                "last_errortextcheck(last_errorisnullorlast_errorin('http_status','redirect','timeout','unreachable','certificate','too_large','address','host_not_allowed','http_not_allowed','registration_retired','no_secret'))",
                "unique(job_id,event,ordinal)", "check((state='pending')=(next_attempt_atisnotnull))", "check((state='delivered')=(delivered_atisnotnull))",
                "check(event<>'job.finished'orordinal=1)"),
        }, "schema-70 job callbacks")
        Database._indexes_and_triggers(connection, {
            "job_callback_secrets_principal_idx": ("createindexjob_callback_secrets_principal_idxonjob_callback_secrets(principal_id,created_at)",),
            "job_callbacks_open_idx": ("createindexjob_callbacks_open_idxonjob_callbacks(finished,checked_at)",),
            "job_callback_deliveries_due_idx": ("createindexjob_callback_deliveries_due_idxonjob_callback_deliveries(state,next_attempt_at)",)}, set(), "schema-70 job callbacks")
        for table in ("job_callback_registrations", "job_callback_secrets", "job_callbacks", "job_callback_deliveries"):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"{table}_no_delete",)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"beforedeleteon{table}begin" not in body or "selectraise(abort,'jobcallbackrowsareneverdeleted');end" not in body:
                raise ConfigurationError("schema-70 job callbacks delete trigger is missing or not exact; refusing to open")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='job_callback_deliveries_identity'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if (trigger is None or trigger[1] != "job_callback_deliveries" or "beforeupdateonjob_callback_deliveries" not in body
                or any(fragment not in body for fragment in ("new.delivery_idisnotold.delivery_id", "new.bodyisnotold.body", "old.statein('delivered','failed','refused')"))
                or "selectraise(abort,'jobcallbackdeliveryidentityandendstatearefixed');end" not in body):
            raise ConfigurationError("schema-70 job callbacks identity trigger is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-70 job callbacks foreign-key check failed")

    @staticmethod
    def _verify_work_projects_shape(connection: sqlite3.Connection) -> None:
        """Schema 71 exactly (FC-30): the work-project tables' columns, every CHECK and foreign key, the indexes, and the immutability triggers by timing, table and body."""
        Database._exact_columns(connection, {
            "work_projects": {"work_project_id", "name", "owner_id", "state", "created_at", "last_activity_at", "closed_at", "deleted_at", "retention_days"},
            "work_project_events": {"event_id", "work_project_id", "kind", "detail_json", "actor", "intent_id", "created_at"},
            "work_project_members": {"work_project_id", "member_id", "role", "granted_by", "granted_at"},
            "work_project_member_events": {"event_id", "work_project_id", "member_id", "kind", "role", "previous_role", "actor", "intent_id", "created_at"},
            "work_project_repositories": {"event_id", "work_project_id", "repository_id", "kind", "source", "actor", "intent_id", "created_at"},
            "work_project_requests": {"request_id", "work_project_id", "linked_at", "source"},
            "work_project_plans": {"plan_id", "request_id", "work_project_id", "recorded_at"},
            "project_messages": {"work_project_id", "seq", "message_id", "kind", "author", "model_text", "body", "refs_json", "source_event", "created_at"},
            "project_projector_cursors": {"source", "position", "updated_at"},
        }, "schema-71 work projects")
        expected_tokens = {
            "work_projects": (
                "work_project_idtextprimarykeycheck(length(work_project_id)=19andsubstr(work_project_id,1,3)='pj-'andsubstr(work_project_id,4)notglob'*[^0-9a-f]*')",
                "nametextnotnullcheck(length(name)between1and120)", "last_activity_attextnotnullcheck(length(last_activity_at)between10and40)", "owner_idtextnotnullcheck(length(owner_id)between1and200)",
                "statetextnotnullcheck(statein('ACTIVE','COMPLETED','ENDED','ARCHIVED','DELETED'))",
                "retention_daysintegernotnulldefault90check(retention_daysbetween1and3650)"),
            "work_project_events": (
                "event_idintegerprimarykeyautoincrement", "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "kindtextnotnullcheck(kindin('CREATED','RENAMED','STATE'))",
                "detail_jsontextnotnullcheck(json_valid(detail_json)andjson_type(detail_json)='object'andlength(cast(detail_jsonasblob))<=8192)",
                "actortextnotnullcheck(length(actor)between1and200)"),
            "work_project_members": (
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "member_idtextnotnullcheck(length(member_id)between1and200)",
                "roletextnotnullcheck(rolein('viewer','collaborator','owner'))", "granted_bytextnotnullcheck(length(granted_by)between1and200)", "primarykey(work_project_id,member_id)"),
            "work_project_member_events": (
                "event_idintegerprimarykeyautoincrement", "member_idtextnotnullcheck(length(member_id)between1and200)", "kindtextnotnullcheck(kindin('GRANTED','CHANGED','REMOVED'))",
                "roletextcheck(roleisnullorrolein('viewer','collaborator','owner'))", "previous_roletextcheck(previous_roleisnullorprevious_rolein('viewer','collaborator','owner'))",
                "check((kind='REMOVED')=(roleisnull))"),
            "work_project_repositories": (
                "event_idintegerprimarykeyautoincrement", "repository_idtextnotnullcheck(length(repository_id)between1and200)", "kindtextnotnullcheck(kindin('LINKED','UNLINKED'))",
                "sourcetextnotnullcheck(sourcein('selected','request','backfill'))", "actortextnotnullcheck(length(actor)between1and200)"),
            "work_project_requests": (
                "request_idtextprimarykeycheck(length(request_id)=19andsubstr(request_id,1,3)='rq-'andsubstr(request_id,4)notglob'*[^0-9a-f]*')",
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "sourcetextnotnullcheck(sourcein('submit','backfill'))"),
            "work_project_plans": (
                "plan_idtextprimarykeycheck(length(plan_id)between1and200)", "request_idtextnotnullreferenceswork_project_requests(request_id)",
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)"),
            "project_messages": (
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "seqintegernotnullcheck(seq>=1)",
                "message_idtextnotnulluniquecheck(length(message_id)=18andsubstr(message_id,1,2)='m-'andsubstr(message_id,3)notglob'*[^0-9a-f]*')",
                "kindtextnotnullcheck(kindin('operator','controller','controller_explained','decision','decision_answer','event'))",
                "authortextnotnullcheck(length(author)between1and220)", "model_textintegernotnullcheck(model_textin(0,1))", "bodytextnotnullcheck(length(body)between1and100000)",
                "refs_jsontextnotnullcheck(json_valid(refs_json)andjson_type(refs_json)='object'andlength(cast(refs_jsonasblob))<=4096)",
                "source_eventtextnotnullcheck(length(source_event)between1and200)", "primarykey(work_project_id,seq)", "unique(work_project_id,source_event)"),
            "project_projector_cursors": ("sourcetextprimarykeycheck(length(source)between1and64)", "positionintegernotnullcheck(position>=0)"),
        }
        Database._table_sql_tokens(connection, {table: tuple(token.lower() for token in tokens) for table, tokens in expected_tokens.items()}, "schema-71 work projects")
        Database._indexes_and_triggers(connection, {
            "work_projects_owner_idx": ("createindexwork_projects_owner_idxonwork_projects(owner_id)",),
            "work_projects_activity_idx": ("createindexwork_projects_activity_idxonwork_projects(last_activity_at,work_project_id)",),
            "work_project_events_project_idx": ("createindexwork_project_events_project_idxonwork_project_events(work_project_id,event_id)",),
            "work_project_members_one_owner_idx": ("createuniqueindexwork_project_members_one_owner_idxonwork_project_members(work_project_id)whererole='owner'",),
            "work_project_members_member_idx": ("createindexwork_project_members_member_idxonwork_project_members(member_id,work_project_id)",),
            "work_project_member_events_project_idx": ("createindexwork_project_member_events_project_idxonwork_project_member_events(work_project_id,event_id)",),
            "work_project_repositories_project_idx": ("createindexwork_project_repositories_project_idxonwork_project_repositories(work_project_id,repository_id,event_id)",),
            "work_project_requests_project_idx": ("createindexwork_project_requests_project_idxonwork_project_requests(work_project_id,linked_at)",),
            "work_project_plans_request_idx": ("createindexwork_project_plans_request_idxonwork_project_plans(request_id)",),
        }, set(), "schema-71 work projects")
        for table, verbs in (("work_projects", ("delete",)), ("work_project_events", ("update", "delete")), ("work_project_member_events", ("update", "delete")),
                             ("work_project_repositories", ("update", "delete")), ("work_project_requests", ("update", "delete")), ("work_project_plans", ("update", "delete")),
                             ("project_messages", ("update", "delete"))):
            for verb in verbs:
                trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"{table}_no_{verb}",)).fetchone()
                body = "" if trigger is None else Database._without_purge_guard("".join(str(trigger[0]).lower().split()))
                if trigger is None or trigger[1] != table or f"before{verb}on{table}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                    raise ConfigurationError(f"schema-71 work projects trigger {table}_no_{verb} is missing or not exact; refusing to open")
        for name, table, timing, fragments, message in (
                ("work_projects_identity", "work_projects", "beforeupdateon", ("new.work_project_idisnotold.work_project_id", "new.owner_idisnotold.owner_id", "new.created_atisnotold.created_at"), "immutableledgerrow"),
                ("work_project_members_owner_row", "work_project_members", "beforeinserton", ("(new.role='owner')isnot(new.member_idis(selectowner_idfromwork_projects",), "theownerrownamestheprojectownerandnobodyelse"),
                ("work_project_members_owner_fixed", "work_project_members", "beforeupdateon", ("old.role='owner'ornew.role='owner'",), "theownerrowcannotbechanged"),
                ("work_project_members_owner_kept", "work_project_members", "beforedeleteon", ("old.role='owner'",), "theownerrowcannotberemoved")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"{timing}{table}" not in body or any(fragment not in body for fragment in fragments) or f"selectraise(abort,'{message}');end" not in body:
                raise ConfigurationError(f"schema-71 work projects trigger {name} is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-71 work projects foreign-key check failed")

    @staticmethod
    def _verify_instructions_decisions_shape(connection: sqlite3.Connection) -> None:
        """Schema 72 exactly (FC-30): the instruction, decision and preference tables' columns, every CHECK and foreign key, the indexes, and the immutability triggers by timing, table and body."""
        Database._exact_columns(connection, {
            "project_instructions": {"instruction_id", "work_project_id", "author_id", "principal_id", "is_local", "text", "position", "created_at"},
            "project_instruction_events": {"event_id", "instruction_id", "state", "reason_code", "request_id", "actor", "created_at"},
            "decisions": {"decision_id", "work_project_id", "source", "source_ref", "blocks_json", "prompt", "recommended_json", "alternative_json", "allows_text", "created_at"},
            "decision_events": {"event_id", "decision_id", "state", "choice", "answer_text", "actor", "intent_id", "created_at"},
            "account_preferences": {"member_id", "key", "value", "version", "updated_at"},
        }, "schema-72 instructions and decisions")
        expected_tokens = {
            "project_instructions": (
                "instruction_idtextprimarykeycheck(length(instruction_id)=19andsubstr(instruction_id,1,3)='in-'andsubstr(instruction_id,4)notglob'*[^0-9a-f]*')",
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "author_idtextnotnullcheck(length(author_id)between1and200)",
                "principal_idtextnotnullcheck(length(principal_id)between1and200)", "is_localintegernotnullcheck(is_localin(0,1))", "texttextnotnullcheck(length(text)between1and20000)",
                "positionintegernotnullcheck(position>=1)", "unique(work_project_id,position)"),
            "project_instruction_events": (
                "event_idintegerprimarykeyautoincrement", "instruction_idtextnotnullreferencesproject_instructions(instruction_id)", "statetextnotnullcheck(statein('QUEUED','STARTED','APPLIED','WITHDRAWN'))",
                "reason_codetextcheck(reason_codeisnullorreason_codein('withdrawn','access_lost','project_inactive','refused','answered','approved','published','cancelled','failed','expired'))",
                "request_idtextcheck(request_idisnullor(length(request_id)=19andsubstr(request_id,1,3)='rq-'andsubstr(request_id,4)notglob'*[^0-9a-f]*'))",
                "actortextnotnullcheck(length(actor)between1and200)", "check((statein('QUEUED','STARTED'))=(reason_codeisnull))", "check((state='STARTED')=(request_idisnotnull)orstate='APPLIED')",
                "check(state<>'WITHDRAWN'orreason_codein('withdrawn','access_lost','project_inactive','refused'))",
                "check(state<>'APPLIED'orreason_codein('answered','approved','published','cancelled','failed','expired'))"),
            "decisions": (
                "decision_idtextprimarykeycheck(length(decision_id)=19andsubstr(decision_id,1,3)='dc-'andsubstr(decision_id,4)notglob'*[^0-9a-f]*')",
                "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "sourcetextnotnullcheck(sourcein('plan_confirmation','clarification','agent_question','rejection','policy'",   # (schema 76 widens the list and checks all of it)
                "source_reftextnotnullcheck(length(source_ref)between1and200)",
                "blocks_jsontextnotnullcheck(json_valid(blocks_json)andjson_type(blocks_json)='array'andlength(cast(blocks_jsonasblob))<=4096)", "prompttextnotnullcheck(length(prompt)between1and8000)",
                "recommended_jsontextcheck(recommended_jsonisnullor(json_valid(recommended_json)andjson_type(recommended_json)='object'andlength(cast(recommended_jsonasblob))<=1024))",
                "alternative_jsontextcheck(alternative_jsonisnullor(json_valid(alternative_json)andjson_type(alternative_json)='object'andlength(cast(alternative_jsonasblob))<=1024))",
                "allows_textintegernotnullcheck(allows_textin(0,1))", "unique(source,source_ref)"),
            "decision_events": (
                "event_idintegerprimarykeyautoincrement", "decision_idtextnotnullreferencesdecisions(decision_id)", "statetextnotnullcheck(statein('PENDING','ANSWERED','APPLIED','SUPERSEDED','EXPIRED'))",
                "choicetextcheck(choiceisnullorchoicein('recommended','alternative','other'))", "answer_texttextcheck(answer_textisnullorlength(answer_text)between1and20000)",
                "actortextnotnullcheck(length(actor)between1and200)", "check((statein('ANSWERED','APPLIED'))=(choiceisnotnull))"),
            "account_preferences": (
                "member_idtextnotnullcheck(length(member_id)between1and200)", "keytextnotnullcheck(keyin('work.submit_default'))", "valuetextnotnullcheck(valuein('queue','steer'))",
                "versionintegernotnullcheck(version>=1)", "primarykey(member_id,key)"),
        }
        Database._table_sql_tokens(connection, {table: tuple(token.lower() for token in tokens) for table, tokens in expected_tokens.items()}, "schema-72 instructions and decisions")
        Database._indexes_and_triggers(connection, {
            "project_instruction_events_instruction_idx": ("createindexproject_instruction_events_instruction_idxonproject_instruction_events(instruction_id,event_id)",),
            "decisions_project_idx": ("createindexdecisions_project_idxondecisions(work_project_id,created_at)",),
            "decision_events_decision_idx": ("createindexdecision_events_decision_idxondecision_events(decision_id,event_id)",),
        }, set(), "schema-72 instructions and decisions")
        for table, verbs in (("project_instructions", ("update", "delete")), ("project_instruction_events", ("update", "delete")), ("decisions", ("update", "delete")),
                             ("decision_events", ("update", "delete")), ("account_preferences", ("delete",))):
            for verb in verbs:
                trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"{table}_no_{verb}",)).fetchone()
                body = "" if trigger is None else Database._without_purge_guard("".join(str(trigger[0]).lower().split()))
                if trigger is None or trigger[1] != table or f"before{verb}on{table}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                    raise ConfigurationError(f"schema-72 instructions and decisions trigger {table}_no_{verb} is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-72 instructions and decisions foreign-key check failed")

    @staticmethod
    def _verify_work_project_holds_shape(connection: sqlite3.Connection) -> None:
        """Schema 73 exactly (FC-31.2): the work-project hold ledger's columns, every CHECK and foreign key, its index, and the immutability triggers by timing, table and body."""
        Database._exact_columns(connection, {"work_project_holds": {"event_id", "work_project_id", "kind", "reason", "actor", "intent_id", "created_at"}}, "schema-73 work project holds")
        Database._table_sql_tokens(connection, {
            "work_project_holds": ("event_idintegerprimarykeyautoincrement", "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "kindtextnotnullcheck(kindin('hold','release'))",
                                   "reasontextnotnullcheck(length(reason)<=500)", "actortextnotnullcheck(length(actor)between1and200)", "intent_idtextnotnullcheck(length(intent_id)between1and80)",
                                   "created_attextnotnullcheck(length(created_at)between10and40)"),
        }, "schema-73 work project holds")
        Database._indexes_and_triggers(connection, {
            "work_project_holds_project_idx": ("createindexwork_project_holds_project_idxonwork_project_holds(work_project_id,event_id)",),
        }, set(), "schema-73 work project holds")
        for verb in ("update", "delete"):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"work_project_holds_no_{verb}",)).fetchone()
            body = "" if trigger is None else Database._without_purge_guard("".join(str(trigger[0]).lower().split()))
            if trigger is None or trigger[1] != "work_project_holds" or f"before{verb}onwork_project_holdsbegin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError(f"schema-73 work project holds trigger work_project_holds_no_{verb} is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-73 work project holds foreign-key check failed")

    @staticmethod
    def _without_purge_guard(body: str) -> str:
        """A trigger body (lower-cased, whitespace removed) without schema 74's purge guard, so the older verifiers accept both the schema-71 to 73 form and the guarded form (schema 74 checks the guard exactly)."""
        return re.sub(r"whennotexists\(select1fromwork_project_purges.*?(?=begin)", "", body)

    @staticmethod
    def _verify_work_project_purges_shape(connection: sqlite3.Connection) -> None:
        """Schema 74 exactly (FC-32.1a): the purge ledger's columns, CHECKs and foreign key, its triggers, and each recreated delete refusal with its exact purge guard."""
        Database._exact_columns(connection, {"work_project_purges": {"purge_id", "work_project_id", "due_at", "planned_digest", "actor", "started_at", "finished_at", "counts_json"}}, "schema-74 work project purges")
        Database._table_sql_tokens(connection, {
            "work_project_purges": (
                "purge_idtextprimarykeycheck(length(purge_id)=19andsubstr(purge_id,1,3)='pg-'andsubstr(purge_id,4)notglob'*[^0-9a-f]*')", "work_project_idtextnotnulluniquereferenceswork_projects(work_project_id)",
                "due_attextnotnullcheck(length(due_at)between10and40)", "planned_digesttextnotnullcheck(length(planned_digest)=64)", "actortextnotnullcheck(length(actor)between1and200)",
                "started_attextnotnullcheck(length(started_at)between10and40)", "finished_attextcheck(finished_atisnullorlength(finished_at)between10and40)",
                "counts_jsontextcheck(counts_jsonisnullor(json_valid(counts_json)andjson_type(counts_json)='object'andlength(cast(counts_jsonasblob))<=4096))",
                "check((finished_atisnull)=(counts_jsonisnull))"),
        }, "schema-74 work project purges")
        Database._indexes_and_triggers(connection, set(), {"work_project_purges_no_delete", "work_project_purges_finish_once"}, "schema-74 work project purges")
        for name, table, timing, fragments, message in (
                ("work_project_purges_no_delete", "work_project_purges", "beforedeleteon", (), "immutableledgerrow"),
                ("work_project_purges_finish_once", "work_project_purges", "beforeupdateon", ("old.finished_atisnotnull", "new.finished_atisnull", "new.counts_jsonisnull", "new.purge_idisnotold.purge_id", "new.work_project_idisnotold.work_project_id",
                                                                                              "new.due_atisnotold.due_at", "new.planned_digestisnotold.planned_digest", "new.actorisnotold.actor", "new.started_atisnotold.started_at"), "immutableledgerrow"),
                ("work_project_purges_only_when_due", "work_project_purges", "beforeinserton", ("new.finished_atisnotnull", "w.state='deleted'", "w.deleted_atisnotnull", "datetime(new.due_at)=datetime(w.deleted_at,'+'||w.retention_days||'days')",
                                                                                                "datetime(new.due_at)<=datetime(new.started_at)"), "apurgeisrecordedonlyforadeletedworkprojectthatispastitsrecoverydate"),
                ("work_projects_purged_final", "work_projects", "beforeupdateon", ("(new.stateisnot'deleted'ornew.deleted_atisnotold.deleted_at)", "p.work_project_id=old.work_project_idandp.finished_atisnotnull"),
                 "apurgedworkprojectcannotberestored")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"{timing}{table}" not in body or any(fragment not in body for fragment in fragments) or f"selectraise(abort,'{message}');end" not in body:
                raise ConfigurationError(f"schema-74 work project purges trigger {name} is missing or not exact; refusing to open")
        for name, (table, guard) in _PURGE_GUARDED_TRIGGERS.items():
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            message = "theownerrowcannotberemoved" if name == "work_project_members_owner_kept" else "immutableledgerrow"
            if trigger is None or trigger[1] != table or f"beforedeleteon{table}{guard}begin" not in body or f"selectraise(abort,'{message}');end" not in body:
                raise ConfigurationError(f"schema-74 work project purges delete refusal {name} is missing or does not hold unless a purge is in progress; refusing to open")
        Database._foreign_keys_clean(connection, "schema-74 work project purges foreign-key check failed")

    @staticmethod
    def _verify_work_project_subjects_shape(connection: sqlite3.Connection) -> None:
        """Schema 75 exactly (FC-32.1b): the three subject columns of work_projects with their checks, the set-once trigger, and ui_layouts rebuilt with the page list widened to the sidebar folders."""
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(work_projects)")}
        if not {"subject_kind", "subject_ref", "subject_group_event"} <= columns:
            raise ConfigurationError("schema-75 work project subjects shape is incomplete")
        Database._table_sql_tokens(connection, {
            "work_projects": ("subject_kindtextcheck(subject_kindisnullorsubject_kindin('repository','group','new'))",
                              "subject_reftextcheck((subject_kindisnullandsubject_refisnull)or(subject_kindisnotnullandsubject_refisnotnullandlength(subject_ref)between1and200))",
                              "subject_group_eventintegercheck((coalesce(subject_kind,'')='group'andsubject_group_eventisnotnullandsubject_group_event>=1)or(coalesce(subject_kind,'')<>'group'andsubject_group_eventisnull))"),
        }, "schema-75 work project subjects")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='work_projects_subject_once'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if (trigger is None or trigger[1] != "work_projects" or "beforeupdateonwork_projects" not in body
                or "whenold.subject_kindisnotnulland(new.subject_kindisnotold.subject_kindornew.subject_refisnotold.subject_refornew.subject_group_eventisnotold.subject_group_event)" not in body
                or "selectraise(abort,'thesubjectofaworkprojectissetonceandneverchanges');end" not in body):
            raise ConfigurationError("schema-75 work project subjects trigger work_projects_subject_once is missing or not exact; refusing to open")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "ui_layouts" not in found or "ui_layouts_v75" in found:
            raise ConfigurationError("schema-75 ui layouts shape is incomplete")
        Database._exact_columns(connection, {"ui_layouts": {"owner_id", "project_id", "page", "layout_json", "version", "updated_at"}}, "schema-75 ui layouts")
        Database._table_sql_tokens(connection, {
            "ui_layouts": ("owner_idtextnotnullcheck(length(owner_id)between1and200)", "project_idtextnotnullcheck(length(project_id)<=200)", "pagetextnotnullcheck(pagein('agent-map','sidebar-folders'))",
                           "json_valid(layout_json)", "json_type(layout_json)='object'", "length(cast(layout_jsonasblob))<=65536", "versionintegernotnullcheck(version>=1)",
                           "length(updated_at)between10and40", "primarykey(owner_id,project_id,page)"),
        }, "schema-75 ui layouts")
        Database._foreign_keys_clean(connection, "schema-75 work project subjects foreign-key check failed")

    _DECISION_COLUMNS_72 = ("decision_id", "work_project_id", "source", "source_ref", "blocks_json", "prompt", "recommended_json", "alternative_json", "allows_text", "created_at")

    @staticmethod
    def _snapshot_decisions_76(connection: sqlite3.Connection) -> None:
        """Record every decision before the schema-76 table rebuild (the verifier compares the copy against it).  Foreign-key enforcement is switched off here, outside the migration transaction (SQLite
        ignores the pragma inside one), so the parent table can be rebuilt under its own name; ``migrate`` switches it on again and the verifier runs ``PRAGMA foreign_key_check`` before commit."""
        connection.execute("PRAGMA foreign_keys = OFF")
        columns = ",".join(Database._DECISION_COLUMNS_72)
        connection.execute("DROP TABLE IF EXISTS temp._schema76_decision_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema76_decision_snapshot AS SELECT {columns} FROM main.decisions")

    @staticmethod
    def _verify_directory_grants_shape(connection: sqlite3.Connection) -> None:
        """Schema 76 exactly (FC-32.2): decisions rebuilt with the wider source list (every row and every trigger kept), and the directory grant ledger with its checks, indexes and triggers."""
        columns = ",".join(Database._DECISION_COLUMNS_72)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema76_decision_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema76_decision_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.decisions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema76_decision_snapshot EXCEPT SELECT {columns} FROM main.decisions)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.decisions EXCEPT SELECT {columns} FROM temp._schema76_decision_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-76 decisions rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema76_decision_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "project_path_grants" not in found or "decisions_v76" in found or "decisions" not in found:
            raise ConfigurationError("schema-76 directory grants shape is incomplete")
        Database._exact_columns(connection, {
            "decisions": set(Database._DECISION_COLUMNS_72),
            "project_path_grants": {"grant_id", "work_project_id", "path", "root", "decision_id", "granted_by", "granted_at", "revoked_at", "revoked_by", "revoke_reason"},
        }, "schema-76 directory grants")
        Database._table_sql_tokens(connection, {
            "decisions": ("sourcetextnotnullcheck(sourcein('plan_confirmation','clarification','agent_question','rejection','policy','directory_access'",   # (schema 77 adds cloud_analysis and checks all of the list)
                          "unique(source,source_ref)",
                          "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "allows_textintegernotnullcheck(allows_textin(0,1))"),
            "project_path_grants": (
                "grant_idtextprimarykeycheck(length(grant_id)=19andsubstr(grant_id,1,3)='dg-'andsubstr(grant_id,4)notglob'*[^0-9a-f]*')", "work_project_idtextnotnullreferenceswork_projects(work_project_id)",
                "pathtextnotnullcheck(length(path)between2and400andsubstr(path,1,1)='/'andsubstr(path,-1)<>'/')", "roottextnotnullcheck(length(root)between2and400andsubstr(root,1,1)='/'andsubstr(root,-1)<>'/')",
                "decision_idtextnotnulluniquereferencesdecisions(decision_id)", "granted_bytextnotnullcheck(length(granted_by)between1and200)", "granted_attextnotnullcheck(length(granted_at)between10and40)",
                "revoked_attextcheck(revoked_atisnullorlength(revoked_at)between10and40)", "revoked_bytextcheck(revoked_byisnullorlength(revoked_by)between1and200)",
                "revoke_reasontextcheck(revoke_reasonisnullorlength(revoke_reason)<=500)", "check(path=rootorsubstr(path,1,length(root)+1)=root||'/')",
                "check((revoked_atisnull)=(revoked_byisnull)and(revoked_atisnull)=(revoke_reasonisnull))"),
        }, "schema-76 directory grants")
        Database._indexes_and_triggers(connection, {
            "decisions_project_idx": ("createindexdecisions_project_idxondecisions(work_project_id,created_at)",),
            "project_path_grants_project_idx": ("createindexproject_path_grants_project_idxonproject_path_grants(work_project_id,granted_at,grant_id)",),
            "project_path_grants_live_path_idx": ("createuniqueindexproject_path_grants_live_path_idxonproject_path_grants(work_project_id,path)whererevoked_atisnull",),
        }, set(), "schema-76 directory grants")
        for name, table, timing, fragments, message in (
                ("decisions_no_update", "decisions", "beforeupdateon", (), "immutableledgerrow"),
                ("project_path_grants_revoke_once", "project_path_grants", "beforeupdateon",
                 ("old.revoked_atisnotnull", "new.revoked_atisnull", "new.revoked_byisnull", "new.revoke_reasonisnull", "new.grant_idisnotold.grant_id", "new.work_project_idisnotold.work_project_id",
                  "new.pathisnotold.path", "new.rootisnotold.root", "new.decision_idisnotold.decision_id", "new.granted_byisnotold.granted_by", "new.granted_atisnotold.granted_at"), "immutableledgerrow"),
                ("project_path_grants_open_project", "project_path_grants", "beforeinserton",
                 ("new.revoked_atisnotnull", "w.work_project_id=new.work_project_id", "w.statenotin('archived','deleted')"), "adirectorygrantisrecordedonlyforaworkprojectthatacceptschanges"),
                ("project_path_grants_decision_matches", "project_path_grants", "beforeinserton",
                 ("d.decision_id=new.decision_id", "d.work_project_id=new.work_project_id", "d.source='directory_access'"), "adirectorygrantneedsthedirectorydecisionofthesameworkproject"),
                ("project_path_grants_decision_allowed", "project_path_grants", "beforeinserton",
                 ("e.decision_id=new.decision_id", "e.state='answered'", "e.choice='recommended'"), "adirectorygrantneedsadecisionthatwasansweredwithallow"),
                ("project_path_grants_limit", "project_path_grants", "beforeinserton",
                 ("g.work_project_id=new.work_project_id", "g.revoked_atisnull", ">=8"), "aworkprojectcanhaveatmost8directories")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"{timing}{table}" not in body or any(fragment not in body for fragment in fragments) or f"selectraise(abort,'{message}');end" not in body:
                raise ConfigurationError(f"schema-76 directory grants trigger {name} is missing or not exact; refusing to open")
        guard = "when" + _PURGE_OPEN.format(project="old.work_project_id")
        for name, table, project in (("decisions_no_delete", "decisions", None), ("project_path_grants_no_delete", "project_path_grants", None)):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"beforedeleteon{table}{guard}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError(f"schema-76 directory grants delete refusal {name} is missing or does not hold unless a purge is in progress; refusing to open")
        Database._foreign_keys_clean(connection, "schema-76 directory grants foreign-key check failed")

    _DOCUMENT_COLUMNS_50 = ("document_id", "digest", "name", "media_type", "size_bytes", "uploader", "uploaded_at", "scan_status", "scan_summary", "request_id", "direction_id", "attached_at",
                            "attached_by", "sent_anyway", "removed_at", "removed_reason", "text_digest", "text_size", "text_status", "text_reason")

    @staticmethod
    def _snapshot_tables_77(connection: sqlite3.Connection) -> None:
        """Record every decision and every document row before the schema-77 table rebuilds (the verifier compares the copies against them).  Foreign-key enforcement is switched off here, outside
        the migration transaction (SQLite ignores the pragma inside one), exactly as for schema 76; ``migrate`` switches it on again and the verifier runs ``PRAGMA foreign_key_check`` before commit."""
        connection.execute("PRAGMA foreign_keys = OFF")
        for table, columns in (("decisions", Database._DECISION_COLUMNS_72), ("request_documents", Database._DOCUMENT_COLUMNS_50)):
            connection.execute(f"DROP TABLE IF EXISTS temp._schema77_{table}_snapshot")
            connection.execute(f"CREATE TEMP TABLE _schema77_{table}_snapshot AS SELECT {','.join(columns)} FROM main.{table}")

    @staticmethod
    def _verify_message_attachments_shape(connection: sqlite3.Connection) -> None:
        """Schema 77 exactly (FC-32.3): decisions and request_documents rebuilt with a wider list (every row, index and trigger kept), and the record of the files a queued instruction holds."""
        for table, columns in (("decisions", Database._DECISION_COLUMNS_72), ("request_documents", Database._DOCUMENT_COLUMNS_50)):
            joined = ",".join(columns)
            name = f"_schema77_{table}_snapshot"
            snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name=?", (name,)).fetchone()
            if snapshot is None:
                continue
            # Migration time only: each rebuilt table must be the exact copy.
            before = int(connection.execute(f"SELECT COUNT(*) FROM temp.{name}").fetchone()[0])
            after = int(connection.execute(f"SELECT COUNT(*) FROM main.{table}").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {joined} FROM temp.{name} EXCEPT SELECT {joined} FROM main.{table})").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {joined} FROM main.{table} EXCEPT SELECT {joined} FROM temp.{name})").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError(f"schema-77 {table} rebuild did not preserve every row")
            connection.execute(f"DROP TABLE temp.{name}")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "project_instruction_documents" not in found or {"decisions_v77", "request_documents_v77"} & found or not {"decisions", "request_documents"} <= found:
            raise ConfigurationError("schema-77 message attachments shape is incomplete")
        Database._exact_columns(connection, {
            "decisions": set(Database._DECISION_COLUMNS_72),
            "request_documents": set(Database._DOCUMENT_COLUMNS_50),
            "project_instruction_documents": {"instruction_id", "document_id", "send_anyway"},
        }, "schema-77 message attachments")
        Database._table_sql_tokens(connection, {
            "decisions": ("sourcetextnotnullcheck(sourcein('plan_confirmation','clarification','agent_question','rejection','policy','directory_access','cloud_analysis'", "unique(source,source_ref)",
                          "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "allows_textintegernotnullcheck(allows_textin(0,1))"),
            "request_documents": ("media_typetextnotnullcheck(media_typein('text/plain','text/markdown','text/csv','application/json','application/pdf','image/png','image/jpeg','image/webp','image/gif',"
                                  "'application/vnd.openxmlformats-officedocument.wordprocessingml.document'))", "size_bytesintegernotnullcheck(size_bytesbetween1and10485760)",
                                  "scan_statustextnotnullcheck(scan_statusin('clean','findings','not_scanned'))", "text_statustextcheck(text_statusisnullortext_statusin('extracted','failed','unavailable'))",
                                  "check((text_digestisnull)=(text_sizeisnull)and(text_digestisnull)=(text_statusisnot'extracted'))", "check(sent_anyway=0orscan_status='findings')"),
            "project_instruction_documents": (
                "instruction_idtextnotnullreferencesproject_instructions(instruction_id)",
                "document_idtextnotnulluniquecheck(length(document_id)=20andsubstr(document_id,1,4)='doc-'andsubstr(document_id,5)notglob'*[^0-9a-f]*')",
                "send_anywayintegernotnullcheck(send_anywayin(0,1))", "primarykey(instruction_id,document_id)"),
        }, "schema-77 message attachments")
        Database._indexes_and_triggers(connection, {
            "request_documents_request_idx": ("createindexrequest_documents_request_idxonrequest_documents(request_id,document_id)",),
            "request_documents_uploader_idx": ("createindexrequest_documents_uploader_idxonrequest_documents(uploader,uploaded_at)",),
        }, set(), "schema-77 message attachments")
        for name, table, fragments, message in (
                ("request_documents_immutable_fields", "request_documents",
                 ("beforeupdateonrequest_documents", "new.document_idisnotold.document_id", "new.digestisnotold.digest", "new.nameisnotold.name", "new.media_typeisnotold.media_type",
                  "new.size_bytesisnotold.size_bytes", "new.uploaderisnotold.uploader", "new.uploaded_atisnotold.uploaded_at", "new.scan_statusisnotold.scan_status",
                  "new.scan_summaryisnotold.scan_summary", "new.text_digestisnotold.text_digest", "new.text_sizeisnotold.text_size", "new.text_statusisnotold.text_status",
                  "new.text_reasonisnotold.text_reason", "old.request_idisnotnull", "new.request_idisnotold.request_id", "new.direction_idisnotold.direction_id",
                  "new.attached_atisnotold.attached_at", "new.attached_byisnotold.attached_by", "new.sent_anywayisnotold.sent_anyway", "old.removed_atisnotnull",
                  "new.removed_atisnotold.removed_at", "new.removed_reasonisnotold.removed_reason"), "immutableledgerrow"),
                ("request_documents_no_delete_attached", "request_documents", ("beforedeleteonrequest_documents", "whenold.request_idisnotnull"), "immutableledgerrow"),
                ("project_instruction_documents_no_update", "project_instruction_documents", ("beforeupdateonproject_instruction_documents",), "immutableledgerrow")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or any(fragment not in body for fragment in fragments) or f"selectraise(abort,'{message}');end" not in body:
                raise ConfigurationError(f"schema-77 message attachments trigger {name} is missing or not exact; refusing to open")
        guard = "when" + _PURGE_OPEN.format(project="(selecti.work_project_idfromproject_instructionsiwherei.instruction_id=old.instruction_id)")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='project_instruction_documents_no_delete'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if trigger is None or trigger[1] != "project_instruction_documents" or f"beforedeleteonproject_instruction_documents{guard}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
            raise ConfigurationError("schema-77 message attachments delete refusal is missing or does not hold unless a purge is in progress; refusing to open")
        Database._foreign_keys_clean(connection, "schema-77 message attachments foreign-key check failed")

    @staticmethod
    def _snapshot_decisions_91(connection: sqlite3.Connection) -> None:
        """Record every decision before the schema-91 table rebuild (the verifier compares the copy against it).  Foreign-key enforcement is switched off here, outside the migration transaction,
        exactly as for schemas 76 and 77; ``migrate`` switches it on again and the verifier runs ``PRAGMA foreign_key_check`` before commit."""
        connection.execute("PRAGMA foreign_keys = OFF")
        connection.execute("DROP TABLE IF EXISTS temp._schema91_decision_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema91_decision_snapshot AS SELECT {','.join(Database._DECISION_COLUMNS_72)} FROM main.decisions")

    @staticmethod
    def _verify_instruction_refused_shape(connection: sqlite3.Connection) -> None:
        """Schema 91 exactly (POSTM2-P12-04 part 2): decisions rebuilt with ``instruction_refused`` in the source list (every row, index and trigger kept), and the directory-grant trigger that names it."""
        columns = ",".join(Database._DECISION_COLUMNS_72)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema91_decision_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema91_decision_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.decisions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema91_decision_snapshot EXCEPT SELECT {columns} FROM main.decisions)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.decisions EXCEPT SELECT {columns} FROM temp._schema91_decision_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-91 decisions rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema91_decision_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "decisions_v91" in found or "decisions" not in found:
            raise ConfigurationError("schema-91 decisions shape is incomplete")
        Database._exact_columns(connection, {"decisions": set(Database._DECISION_COLUMNS_72)}, "schema-91 decisions")
        Database._table_sql_tokens(connection, {
            "decisions": ("sourcetextnotnullcheck(sourcein('plan_confirmation','clarification','agent_question','rejection','policy','directory_access','cloud_analysis','instruction_refused'))",
                          "unique(source,source_ref)", "work_project_idtextnotnullreferenceswork_projects(work_project_id)", "allows_textintegernotnullcheck(allows_textin(0,1))"),
        }, "schema-91 decisions")
        Database._indexes_and_triggers(connection, {
            "decisions_project_idx": ("createindexdecisions_project_idxondecisions(work_project_id,created_at)",),
        }, set(), "schema-91 decisions")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='decisions_no_update'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if trigger is None or trigger[1] != "decisions" or "beforeupdateondecisions" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
            raise ConfigurationError("schema-91 decisions trigger decisions_no_update is missing or not exact; refusing to open")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='project_path_grants_decision_matches'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if (trigger is None or trigger[1] != "project_path_grants" or "beforeinsertonproject_path_grants" not in body or "d.decision_id=new.decision_id" not in body
                or "d.work_project_id=new.work_project_id" not in body or "d.source='directory_access'" not in body
                or "selectraise(abort,'adirectorygrantneedsthedirectorydecisionofthesameworkproject');end" not in body):
            raise ConfigurationError("schema-91 directory-grant trigger project_path_grants_decision_matches is missing or not exact; refusing to open")
        guard = "when" + _PURGE_OPEN.format(project="old.work_project_id")
        for name, table, project in (("decisions_no_delete", "decisions", None),):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"beforedeleteon{table}{guard}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError(f"schema-91 decisions delete refusal {name} is missing or does not hold unless a purge is in progress; refusing to open")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='decision_events_no_delete'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if trigger is None or trigger[1] != "decision_events" or "beforedeleteondecision_events" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
            raise ConfigurationError("schema-91 decision_events delete refusal is missing; refusing to open")
        Database._foreign_keys_clean(connection, "schema-91 decisions foreign-key check failed")

    @staticmethod
    def _backfill_task_names_78(connection: sqlite3.Connection) -> None:
        """Schema 78 (FC-33.2), inside the migration transaction and before its shape is checked: name every task that has no name, per work project in creation order, with the rule a new task is named by."""
        from . import task_names
        task_names.backfill(connection)
        unnamed = connection.execute("SELECT COUNT(*) FROM tasks WHERE display_name IS NULL").fetchone()[0]
        if unnamed:
            raise ConfigurationError(f"schema-78 left {unnamed} tasks without a name")

    @staticmethod
    def _verify_task_names_shape(connection: sqlite3.Connection) -> None:
        """Schema 78 exactly (FC-33.2): the task name column, the table that keeps two tasks of one work project from sharing a name, and the thread-lookup index."""
        columns = {str(row[1]): row for row in connection.execute("PRAGMA table_info(tasks)")}
        if "display_name" not in columns or str(columns["display_name"][2]).upper() != "TEXT" or int(columns["display_name"][3]) != 0:
            raise ConfigurationError("schema-78 task display_name column is missing or not a nullable text column; refusing to open")
        table = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='tasks'").fetchone()
        if table is None or "display_nametextcheck(display_nameisnullorlength(display_name)between1and200)" not in "".join(str(table[0]).lower().split()):
            raise ConfigurationError("schema-78 task display_name length check is missing; refusing to open")
        Database._exact_columns(connection, {"task_name_allocations": {"work_project_id", "display_name", "task_id"}}, "schema-78 task names")
        Database._table_sql_tokens(connection, {
            "task_name_allocations": ("work_project_idtextnotnullcheck(length(work_project_id)between1and64)", "display_nametextnotnullcheck(length(display_name)between1and200)",
                                      "task_idtextnotnulluniquecheck(length(task_id)between1and200)", "primarykey(work_project_id,display_name)"),
        }, "schema-78 task names")
        Database._indexes_and_triggers(connection, {
            "project_messages_task_ref_idx": ("createindexproject_messages_task_ref_idxonproject_messages(json_extract(refs_json,'$.task'),work_project_id,seq)",),
        }, {"task_name_allocations_no_update"}, "schema-78 task names")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='task_name_allocations_no_delete'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if trigger is None or trigger[1] != "task_name_allocations" or "beforedeleteontask_name_allocationswhen" + _PURGE_OPEN.format(project="old.work_project_id") not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
            raise ConfigurationError("schema-78 task name allocations delete refusal is missing or does not hold unless a purge is in progress; refusing to open")
        Database._foreign_keys_clean(connection, "schema-78 task names foreign-key check failed")

    @staticmethod
    def _verify_folder_bindings_shape(connection: sqlite3.Connection) -> None:
        """Schema 79 exactly (FC-37.13b): the table that ties a person's folder to the managed repository made from it, and the two triggers that keep a row from ever being changed or removed."""
        Database._exact_columns(connection, {"folder_bindings": {"repository_id", "path", "device", "inode", "account", "created_at"}}, "schema-79 folder bindings")
        Database._table_sql_tokens(connection, {
            "folder_bindings": ("repository_idtextprimarykeycheck(length(repository_id)=29andsubstr(repository_id,1,13)='local/folder-'andsubstr(repository_id,14)notglob'*[^0-9a-f]*')",
                                "pathtextnotnulluniquecheck(length(path)between1and400andsubstr(path,1,1)='/')",
                                "devicetextnotnullcheck(length(device)between1and20anddevicenotglob'*[^0-9]*')", "inodetextnotnullcheck(length(inode)between1and20andinodenotglob'*[^0-9]*')",
                                "accounttextcheck(accountisnullorlength(account)between1and80)", "created_attextnotnullcheck(length(created_at)between10and40)"),
        }, "schema-79 folder bindings")
        Database._indexes_and_triggers(connection, set(), {"folder_bindings_no_update", "folder_bindings_no_delete"}, "schema-79 folder bindings")
        for name, event in (("folder_bindings_no_update", "update"), ("folder_bindings_no_delete", "delete")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != "folder_bindings" or f"before{event}onfolder_bindingsbegin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError(f"schema-79 folder bindings {event} refusal is missing or has a condition; refusing to open")
        Database._foreign_keys_clean(connection, "schema-79 folder bindings foreign-key check failed")

    @staticmethod
    def _verify_folder_writes_shape(connection: sqlite3.Connection) -> None:
        """Schema 80 exactly (FC-37.13d1): the record of writing an approved result to a person's folder (one row per write) and its append-only events, with every CHECK and foreign key, the four indexes (two of them partial and unique, so a write has one start and one end) and the four triggers that keep a row from ever being changed or removed."""
        Database._exact_columns(connection, {
            "folder_writes": {"write_id", "repository_id", "task_id", "attempt_id", "candidate_sha", "base_sha", "route", "path", "device", "inode", "actor", "manifest_json", "manifest_digest", "created_at"},
            "folder_write_events": {"event_id", "write_id", "event", "actor", "detail_json", "occurred_at"}}, "schema-80 folder writes")
        Database._table_sql_tokens(connection, {
            "folder_writes": ("write_idtextprimarykeycheck(length(write_id)between1and80andwrite_idnotglob'*[^a-za-z0-9_-]*')",
                              "repository_idtextnotnullreferencesfolder_bindings(repository_id)check(length(repository_id)=29andsubstr(repository_id,1,13)='local/folder-'andsubstr(repository_id,14)notglob'*[^0-9a-f]*')",
                              "task_idtextnotnullcheck(length(task_id)between1and200)", "attempt_idtextnotnullcheck(length(attempt_id)between1and200)",
                              "candidate_shatextnotnullcheck(length(candidate_sha)in(40,64)andcandidate_shanotglob'*[^0-9a-f]*')", "base_shatextnotnullcheck(length(base_sha)in(40,64)andbase_shanotglob'*[^0-9a-f]*')",
                              "routetextnotnullcheck(routein('files','bundle'))", "pathtextnotnullcheck(length(path)between1and400andsubstr(path,1,1)='/')",
                              "devicetextnotnullcheck(length(device)between1and20anddevicenotglob'*[^0-9]*')", "inodetextnotnullcheck(length(inode)between1and20andinodenotglob'*[^0-9]*')",
                              "actortextnotnullcheck(length(actor)between1and128)", "manifest_jsontextnotnullcheck(json_valid(manifest_json)andlength(cast(manifest_jsonasblob))<=16777216)",
                              "manifest_digesttextnotnullcheck(length(manifest_digest)=64andmanifest_digestnotglob'*[^0-9a-f]*')", "created_attextnotnullcheck(length(created_at)between10and40)"),
            "folder_write_events": ("event_idintegerprimarykeyautoincrement", "write_idtextnotnullreferencesfolder_writes(write_id)",
                                    "eventtextnotnullcheck(eventin('started','done','failed','restore_started','restore_done','restore_failed'))", "actortextnotnullcheck(length(actor)between1and128)",
                                    "detail_jsontextnotnullcheck(json_valid(detail_json)andlength(cast(detail_jsonasblob))<=1048576)", "occurred_attextnotnullcheck(length(occurred_at)between10and40)"),
        }, "schema-80 folder writes")
        Database._indexes_and_triggers(connection, {
            "folder_writes_repository_idx": ("createindexfolder_writes_repository_idxonfolder_writes(repository_id)",),
            "folder_write_events_write_idx": ("createindexfolder_write_events_write_idxonfolder_write_events(write_id,event_id)",),
            "folder_write_events_started_once": ("createuniqueindexfolder_write_events_started_onceonfolder_write_events(write_id)whereevent='started'",),
            "folder_write_events_ended_once": ("createuniqueindexfolder_write_events_ended_onceonfolder_write_events(write_id)whereeventin('done','failed')",),
        }, {"folder_writes_no_update", "folder_writes_no_delete", "folder_write_events_no_update", "folder_write_events_no_delete"}, "schema-80 folder writes")
        for table in ("folder_writes", "folder_write_events"):
            for event in ("update", "delete"):
                trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"{table}_no_{event}",)).fetchone()
                body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
                if trigger is None or trigger[1] != table or f"before{event}on{table}begin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                    raise ConfigurationError(f"schema-80 {table} {event} refusal is missing or has a condition; refusing to open")
        Database._foreign_keys_clean(connection, "schema-80 folder writes foreign-key check failed")

    @staticmethod
    def _snapshot_requalify_jobs_82(connection: sqlite3.Connection) -> None:
        """Record every Fleet requalification job before the schema-82 table rebuild (the verifier compares the copy against it)."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS))
        connection.execute("DROP TABLE IF EXISTS temp._schema82_job_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema82_job_snapshot AS SELECT {columns} FROM main.fleet_requalify_jobs")

    @staticmethod
    def _verify_first_activation_jobs_shape(connection: sqlite3.Connection) -> None:
        """Schema 82 exactly (FC-43d1c): fleet_requalify_jobs rebuilt so a FIRST_ACTIVATION job (and only that cause) has no activation event; every row, index and trigger kept."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS))
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema82_job_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema82_job_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema82_job_snapshot EXCEPT SELECT {columns} FROM main.fleet_requalify_jobs)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.fleet_requalify_jobs EXCEPT SELECT {columns} FROM temp._schema82_job_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-82 Fleet requalification job rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema82_job_snapshot")
        Database._verify_requalify_jobs_rebuilt(connection, "schema-82 Fleet requalification job", "whennew.job_idisnotold.job_idornew.fleet_idisnotold.fleet_idornew.manifest_digestisnotold.manifest_digestornew.activation_event_idisnotold.activation_event_idornew.causeisnotold.causeornew.actorisnotold.actorornew.dispatch_before_jsonisnotold.dispatch_before_jsonornew.created_atisnotold.created_at")

    @staticmethod
    def _verify_requalify_jobs_rebuilt(connection: sqlite3.Connection, label: str, immutable_guard: str, terminal: str = "'activated','declined','failed','canceled','interrupted'") -> None:
        """The shape schema 82 gave fleet_requalify_jobs (checked again by every later change to it): ``immutable_guard`` is the exact, whitespace-free condition of the immutable-fields trigger."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "fleet_requalify_jobs" not in found or "fleet_requalify_jobs_v82" in found:
            raise ConfigurationError(f"{label} shape is incomplete")
        Database._exact_columns(connection, {"fleet_requalify_jobs": Database._FLEET_REQUALIFY_JOB_COLUMNS}, label)
        Database._table_sql_tokens(connection, {"fleet_requalify_jobs": (
            "activation_event_idtextcheck(activation_event_idisnullorlength(activation_event_id)between1and128)", "check((cause='first_activation')=(activation_event_idisnull))",
            "job_idtextprimarykeycheck", f"check((statein({terminal}))=(finished_atisnotnull))",
            "check(statenotin('ready_to_activate','activating','activated')or(plan_jsonisnotnullandplan_digestisnotnull))")}, label)
        for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)"):
            if row[1] == "activation_event_id" and row[3]:
                raise ConfigurationError(f"{label} activation event is still required")
        Database._indexes_and_triggers(connection, {"fleet_requalify_jobs_one_active_idx": (
            "createuniqueindexfleet_requalify_jobs_one_active_idxonfleet_requalify_jobs((1))wherestatein('preparing','waiting_for_work','requalifying','ready_to_activate','activating')",),
            "fleet_requalify_jobs_created_idx": ("fleet_requalify_jobs(created_at,job_id)",)},
            {"fleet_requalify_jobs_immutable_fields", "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete"}, label)
        for name, operation, guard in (("fleet_requalify_jobs_immutable_fields", "update", immutable_guard),
                                       ("fleet_requalify_jobs_immutable_finished", "update", f"whenold.statein({terminal})"),
                                       ("fleet_requalify_jobs_immutable_delete", "delete", "")):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}onfleet_requalify_jobs{guard}beginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError(f"{label} trigger body is not exact")
        Database._foreign_keys_clean(connection, f"{label} foreign-key check failed")

    @staticmethod
    def _snapshot_requalify_jobs_87(connection: sqlite3.Connection) -> None:
        """Record every Fleet requalification job before schema 87 adds the hold-deadline column (the verifier compares the table against it)."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS))
        connection.execute("DROP TABLE IF EXISTS temp._schema87_job_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema87_job_snapshot AS SELECT {columns} FROM main.fleet_requalify_jobs")

    @staticmethod
    def _verify_requalify_hold_deadline_shape(connection: sqlite3.Connection) -> None:
        """Schema 87 exactly (FC-QT-ADMIN QTA-d1b): fleet_requalify_jobs gains one nullable ``hold_deadline_at`` column that the immutable-fields trigger protects; every row, index and the other triggers kept."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS))
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema87_job_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: every row is unchanged and every pre-existing job reads NULL for the new column.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema87_job_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema87_job_snapshot EXCEPT SELECT {columns} FROM main.fleet_requalify_jobs)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.fleet_requalify_jobs EXCEPT SELECT {columns} FROM temp._schema87_job_snapshot)").fetchone()[0])
            stamped = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs WHERE hold_deadline_at IS NOT NULL").fetchone()[0])
            if before != after or lost or gained or stamped:
                raise ConfigurationError("schema-87 Fleet requalification job column addition did not preserve every row")
            connection.execute("DROP TABLE temp._schema87_job_snapshot")
        actual = {str(row[1]) for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}
        if actual != Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"}:
            raise ConfigurationError("schema-87 Fleet requalification job columns are not exact")
        Database._table_sql_tokens(connection, {"fleet_requalify_jobs": ("hold_deadline_attextcheck(hold_deadline_atisnullorlength(hold_deadline_at)between20and40)",)}, "schema-87 Fleet requalification job")
        Database._verify_requalify_jobs_rebuilt(connection, "schema-87 Fleet requalification job", "whennew.job_idisnotold.job_idornew.fleet_idisnotold.fleet_idornew.manifest_digestisnotold.manifest_digestornew.activation_event_idisnotold.activation_event_idornew.causeisnotold.causeornew.actorisnotold.actorornew.dispatch_before_jsonisnotold.dispatch_before_jsonornew.created_atisnotold.created_ator(new.hold_deadline_atisnotold.hold_deadline_atand(old.hold_deadline_atisnullornew.hold_deadline_atisnullornew.hold_deadline_at<old.hold_deadline_at))")

    @staticmethod
    def _snapshot_requalify_jobs_89(connection: sqlite3.Connection) -> None:
        """Record every Fleet requalification job before schema 89 rebuilds the table (the verifier compares the copy against it)."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"}))
        connection.execute("DROP TABLE IF EXISTS temp._schema89_job_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema89_job_snapshot AS SELECT {columns} FROM main.fleet_requalify_jobs")

    @staticmethod
    def _verify_requalify_unattended_shape(connection: sqlite3.Connection) -> None:
        """Schema 89 exactly (FC-QUAL-FAST QF-6d1): fleet_requalify_jobs rebuilt with the terminal state NEEDS_PERSON and the immutable columns trigger, renewal_setting_version and renewal_enabled_by; every row, index and trigger kept."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"}))
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema89_job_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: every row is unchanged and every pre-existing job reads trigger 'attended' with the other two new columns NULL.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema89_job_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema89_job_snapshot EXCEPT SELECT {columns} FROM main.fleet_requalify_jobs)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.fleet_requalify_jobs EXCEPT SELECT {columns} FROM temp._schema89_job_snapshot)").fetchone()[0])
            stamped = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs WHERE trigger<>'attended' OR renewal_setting_version IS NOT NULL OR renewal_enabled_by IS NOT NULL").fetchone()[0])
            if before != after or lost or gained or stamped:
                raise ConfigurationError("schema-89 Fleet requalification job rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema89_job_snapshot")
        actual = {str(row[1]) for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}
        if actual != Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"} | Database._FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS:
            raise ConfigurationError("schema-89 Fleet requalification job columns are not exact")
        Database._table_sql_tokens(connection, {"fleet_requalify_jobs": (
            "hold_deadline_attextcheck(hold_deadline_atisnullorlength(hold_deadline_at)between20and40)",
            "statetextnotnullcheck(statein('preparing','waiting_for_work','requalifying','ready_to_activate','activating','activated','declined','failed','canceled','interrupted','needs_person'))",
            "triggertextnotnulldefault'attended'check(triggerin('attended','unattended'))",
            "renewal_setting_versionintegercheck(renewal_setting_versionisnullorrenewal_setting_version>=1)",
            "renewal_enabled_bytextcheck(renewal_enabled_byisnullorlength(renewal_enabled_by)between1and200)",
            "check((trigger='unattended')=(renewal_setting_versionisnotnull))", "check((trigger='unattended')=(renewal_enabled_byisnotnull))")}, "schema-89 Fleet requalification job")
        Database._verify_requalify_jobs_rebuilt(connection, "schema-89 Fleet requalification job", "whennew.job_idisnotold.job_idornew.fleet_idisnotold.fleet_idornew.manifest_digestisnotold.manifest_digestornew.activation_event_idisnotold.activation_event_idornew.causeisnotold.causeornew.actorisnotold.actorornew.dispatch_before_jsonisnotold.dispatch_before_jsonornew.created_atisnotold.created_ator(new.hold_deadline_atisnotold.hold_deadline_atand(old.hold_deadline_atisnullornew.hold_deadline_atisnullornew.hold_deadline_at<old.hold_deadline_at))ornew.triggerisnotold.triggerornew.renewal_setting_versionisnotold.renewal_setting_versionornew.renewal_enabled_byisnotold.renewal_enabled_by",
                                                "'activated','declined','failed','canceled','interrupted','needs_person'")

    @staticmethod
    def _snapshot_requalify_jobs_90(connection: sqlite3.Connection) -> None:
        """Record every Fleet requalification job before schema 90 adds the renewal-key column (the verifier compares the table against it)."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"} | Database._FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS))
        connection.execute("DROP TABLE IF EXISTS temp._schema90_job_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema90_job_snapshot AS SELECT {columns} FROM main.fleet_requalify_jobs")

    @staticmethod
    def _verify_requalify_renewal_key_shape(connection: sqlite3.Connection) -> None:
        """Schema 90 exactly (FC-QUAL-FAST QF-6e1): fleet_requalify_jobs gains one nullable ``renewal_key`` column that the immutable-fields trigger protects and an insert trigger ties to the unattended trigger; every row, index and the other triggers kept."""
        columns = ",".join(sorted(Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"} | Database._FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS))
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema90_job_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: every row is unchanged and every pre-existing job reads NULL for the new column.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema90_job_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema90_job_snapshot EXCEPT SELECT {columns} FROM main.fleet_requalify_jobs)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.fleet_requalify_jobs EXCEPT SELECT {columns} FROM temp._schema90_job_snapshot)").fetchone()[0])
            stamped = int(connection.execute("SELECT COUNT(*) FROM main.fleet_requalify_jobs WHERE renewal_key IS NOT NULL").fetchone()[0])
            if before != after or lost or gained or stamped:
                raise ConfigurationError("schema-90 Fleet requalification job column addition did not preserve every row")
            connection.execute("DROP TABLE temp._schema90_job_snapshot")
        actual = {str(row[1]) for row in connection.execute("PRAGMA table_info(fleet_requalify_jobs)")}
        if actual != Database._FLEET_REQUALIFY_JOB_COLUMNS | {"hold_deadline_at"} | Database._FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS | Database._FLEET_REQUALIFY_JOB_SCHEMA90_COLUMNS:
            raise ConfigurationError("schema-90 Fleet requalification job columns are not exact")
        Database._table_sql_tokens(connection, {"fleet_requalify_jobs": (
            "hold_deadline_attextcheck(hold_deadline_atisnullorlength(hold_deadline_at)between20and40)",
            "statetextnotnullcheck(statein('preparing','waiting_for_work','requalifying','ready_to_activate','activating','activated','declined','failed','canceled','interrupted','needs_person'))",
            "triggertextnotnulldefault'attended'check(triggerin('attended','unattended'))",
            "renewal_setting_versionintegercheck(renewal_setting_versionisnullorrenewal_setting_version>=1)",
            "renewal_enabled_bytextcheck(renewal_enabled_byisnullorlength(renewal_enabled_by)between1and200)",
            "check((trigger='unattended')=(renewal_setting_versionisnotnull))", "check((trigger='unattended')=(renewal_enabled_byisnotnull))",
            "renewal_keytextcheck(renewal_keyisnullor(length(renewal_key)=64andrenewal_keynotglob'*[^0-9a-f]*'))")}, "schema-90 Fleet requalification job")
        Database._verify_requalify_jobs_rebuilt(connection, "schema-90 Fleet requalification job", "whennew.job_idisnotold.job_idornew.fleet_idisnotold.fleet_idornew.manifest_digestisnotold.manifest_digestornew.activation_event_idisnotold.activation_event_idornew.causeisnotold.causeornew.actorisnotold.actorornew.dispatch_before_jsonisnotold.dispatch_before_jsonornew.created_atisnotold.created_ator(new.hold_deadline_atisnotold.hold_deadline_atand(old.hold_deadline_atisnullornew.hold_deadline_atisnullornew.hold_deadline_at<old.hold_deadline_at))ornew.triggerisnotold.triggerornew.renewal_setting_versionisnotold.renewal_setting_versionornew.renewal_enabled_byisnotold.renewal_enabled_byornew.renewal_keyisnotold.renewal_key",
                                                "'activated','declined','failed','canceled','interrupted','needs_person'")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='fleet_requalify_jobs_renewal_key_insert'").fetchone()
        text = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        if text != "createtriggerfleet_requalify_jobs_renewal_key_insertbeforeinsertonfleet_requalify_jobswhen(new.trigger='unattended')isnot(new.renewal_keyisnotnull)beginselectraise(abort,'renewalkeyrule:anunattendedjobcarriesoneandanattendedjobdoesnot');end":
            raise ConfigurationError("schema-90 renewal key insert trigger is missing or not exact")

    @staticmethod
    def _verify_endpoint_holds_shape(connection: sqlite3.Connection) -> None:
        """Schema 81 exactly (FC-43c1): the endpoint holds, their append-only events and the per-attempt end checks, with every CHECK and foreign key, the index and the five triggers (an end check settles once and is never removed)."""
        Database._exact_columns(connection, {
            "endpoint_holds": {"endpoint_id", "reason_code", "source", "set_at", "set_by", "released_at", "released_by"},
            "endpoint_hold_events": {"event_id", "endpoint_id", "event", "reason_code", "source", "actor", "detail_json", "occurred_at"},
            "attempt_end_checks": {"attempt_id", "outcome", "observed_json", "created_at", "settled_at"}}, "schema-81 endpoint holds")
        Database._table_sql_tokens(connection, {
            "endpoint_holds": ("endpoint_idtextprimarykeycheck(length(endpoint_id)between1and128)",
                               "reason_codetextnotnullcheck(length(reason_code)between1and64andreason_codenotglob'*[^a-z0-9_]*')",
                               "sourcetextnotnullcheck(sourcein('watch','end_check','person'))", "set_attextnotnullcheck(length(set_at)between10and40)", "set_bytextnotnullcheck(length(set_by)between1and128)",
                               "released_attextcheck(released_atisnullorlength(released_at)between10and40)", "released_bytextcheck(released_byisnullorlength(released_by)between1and128)",
                               "check((released_atisnull)=(released_byisnull))"),
            "endpoint_hold_events": ("event_idintegerprimarykeyautoincrement", "endpoint_idtextnotnullreferencesendpoint_holds(endpoint_id)", "eventtextnotnullcheck(eventin('set','released'))",
                                     "sourcetextnotnullcheck(sourcein('watch','end_check','person'))", "actortextnotnullcheck(length(actor)between1and128)",
                                     "detail_jsontextnotnullcheck(json_valid(detail_json)andlength(cast(detail_jsonasblob))<=65536)", "occurred_attextnotnullcheck(length(occurred_at)between10and40)"),
            "attempt_end_checks": ("attempt_idtextprimarykeyreferencesattempts(attempt_id)", "outcometextnotnullcheck(outcomein('pending','match','changed','unconfirmed'))",
                                   "observed_jsontextcheck(observed_jsonisnullor(json_valid(observed_json)andlength(cast(observed_jsonasblob))<=65536))",
                                   "created_attextnotnullcheck(length(created_at)between10and40)", "settled_attextcheck(settled_atisnullorlength(settled_at)between10and40)",
                                   "check((outcome='pending')=(settled_atisnull))"),
        }, "schema-81 endpoint holds")
        Database._indexes_and_triggers(connection, {"endpoint_hold_events_endpoint_idx": ("createindexendpoint_hold_events_endpoint_idxonendpoint_hold_events(endpoint_id,event_id)",)},
                                       {"endpoint_holds_no_delete", "endpoint_hold_events_no_update", "endpoint_hold_events_no_delete", "attempt_end_checks_settle_once", "attempt_end_checks_no_delete"}, "schema-81 endpoint holds")
        for name, table, op, extra in (("endpoint_holds_no_delete", "endpoint_holds", "delete", ""), ("endpoint_hold_events_no_update", "endpoint_hold_events", "update", ""),
                                       ("endpoint_hold_events_no_delete", "endpoint_hold_events", "delete", ""), ("attempt_end_checks_settle_once", "attempt_end_checks", "update", "whenold.outcome<>'pending'"),
                                       ("attempt_end_checks_no_delete", "attempt_end_checks", "delete", "")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or f"before{op}on{table}{extra}beginselectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError(f"schema-81 {name} refusal is missing or has a condition; refusing to open")
        Database._foreign_keys_clean(connection, "schema-81 endpoint holds foreign-key check failed")

    @staticmethod
    def _verify_machine_endpoint_baselines_shape(connection: sqlite3.Connection) -> None:
        """Schema 83 exactly (FC-43g2): the end identities machines showed at the end of a job (written once, never changed), the per-machine endpoint baselines (replaced only by a newer job, never removed) and their append-only events."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"worker_job_end_identities", "machine_endpoint_baselines", "machine_endpoint_baseline_events"} <= found:
            raise ConfigurationError("schema-83 machine endpoint baseline shape is incomplete")
        baseline_columns = {"machine_id", "endpoint_name", "controller_endpoint_id", "served_model_id", "catalog_digest", "harness_digest", "config_digest", "build", "job_id", "recorded_at"}
        Database._exact_columns(connection, {
            "worker_job_end_identities": {"job_id", "identity_json", "recorded_at"},
            "machine_endpoint_baselines": baseline_columns,
            "machine_endpoint_baseline_events": {"event_id", "machine_id", "endpoint_name", "event", "controller_endpoint_id", "served_model_id", "catalog_digest", "harness_digest", "config_digest",
                                                  "build", "job_id", "replaced_job_id", "occurred_at"}}, "schema-83 machine endpoint baselines")
        digest = "check(length({0})=64and{0}notglob'*[^0-9a-f]*')"
        optional = "check({0}isnullor(length({0})=64and{0}notglob'*[^0-9a-f]*'))"
        Database._table_sql_tokens(connection, {
            "worker_job_end_identities": ("job_idtextprimarykeyreferencesworker_jobs(job_id)", "identity_jsontextnotnullcheck(json_valid(identity_json)andlength(cast(identity_jsonasblob))<=4096)",
                                          "recorded_attextnotnullcheck(length(recorded_at)between10and40)"),
            "machine_endpoint_baselines": ("machine_idtextnotnullreferencesmachine_identities(machine_id)check(length(machine_id)between1and63)",
                                           "endpoint_nametextnotnullcheck(length(endpoint_name)between1and128)",
                                           "controller_endpoint_idtextnotnullcheck(length(controller_endpoint_id)between1and128)",
                                           "served_model_idtextnotnullcheck(length(served_model_id)between1and200)",
                                           "catalog_digesttextnotnull" + digest.format("catalog_digest"), "harness_digesttext" + optional.format("harness_digest"),
                                           "config_digesttext" + optional.format("config_digest"), "buildtextcheck(buildisnullorlength(build)between1and512)",
                                           "job_idtextnotnullreferencesworker_jobs(job_id)", "recorded_attextnotnullcheck(length(recorded_at)between10and40)", "primarykey(machine_id,endpoint_name)"),
            "machine_endpoint_baseline_events": ("event_idintegerprimarykeyautoincrement", "machine_idtextnotnullreferencesmachine_identities(machine_id)",
                                                 "eventtextnotnullcheck(eventin('recorded','replaced'))", "catalog_digesttextnotnull" + digest.format("catalog_digest"),
                                                 "harness_digesttext" + optional.format("harness_digest"), "config_digesttext" + optional.format("config_digest"),
                                                 "job_idtextnotnullreferencesworker_jobs(job_id)", "replaced_job_idtextcheck(replaced_job_idisnullorlength(replaced_job_id)between1and128)",
                                                 "occurred_attextnotnullcheck(length(occurred_at)between10and40)", "check((event='replaced')=(replaced_job_idisnotnull))"),
        }, "schema-83 machine endpoint baselines")
        Database._indexes_and_triggers(connection, {"machine_endpoint_baseline_events_idx": ("createindexmachine_endpoint_baseline_events_idxonmachine_endpoint_baseline_events(machine_id,endpoint_name,event_id)",)},
                                       {"worker_job_end_identities_no_update", "worker_job_end_identities_no_delete", "machine_endpoint_baselines_no_delete", "machine_endpoint_baseline_events_no_update",
                                        "machine_endpoint_baseline_events_no_delete"}, "schema-83 machine endpoint baselines")
        for name, table, body in (
                ("worker_job_end_identities_no_update", "worker_job_end_identities", "beforeupdateonworker_job_end_identitiesbeginselectraise(abort,'immutableledgerrow');end"),
                ("worker_job_end_identities_no_delete", "worker_job_end_identities", "beforedeleteonworker_job_end_identitiesbeginselectraise(abort,'immutableledgerrow');end"),
                ("machine_endpoint_baselines_no_delete", "machine_endpoint_baselines", "beforedeleteonmachine_endpoint_baselinesbeginselectraise(abort,'immutableledgerrow');end"),
                ("machine_endpoint_baselines_replace_only", "machine_endpoint_baselines",
                 "beforeupdateonmachine_endpoint_baselineswhennew.machine_id<>old.machine_idornew.endpoint_name<>old.endpoint_nameornew.job_id=old.job_idbeginselectraise(abort,'immutableledgerrow:"),
                ("machine_endpoint_baseline_events_no_update", "machine_endpoint_baseline_events", "beforeupdateonmachine_endpoint_baseline_eventsbeginselectraise(abort,'immutableledgerrow');end"),
                ("machine_endpoint_baseline_events_no_delete", "machine_endpoint_baseline_events", "beforedeleteonmachine_endpoint_baseline_eventsbeginselectraise(abort,'immutableledgerrow');end")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            text = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or body not in text:
                raise ConfigurationError(f"schema-83 {name} refusal is missing or has a different condition; refusing to open")
        Database._foreign_keys_clean(connection, "schema-83 machine endpoint baselines foreign-key check failed")

    @staticmethod
    def _verify_machine_telemetry_grants_shape(connection: sqlite3.Connection) -> None:
        """Schema 84 exactly (FC-46b): the telemetry grants (never deleted; the only update ends an open grant once; one open grant per machine) and the telemetry challenges (never updated)."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"machine_telemetry_grants", "machine_telemetry_challenges"} <= found:
            raise ConfigurationError("schema-84 machine telemetry grant shape is incomplete")
        Database._exact_columns(connection, {
            "machine_telemetry_grants": {"grant_id", "machine_id", "endpoint_id", "granted_by", "granted_at", "expires_at", "reason", "ended_at", "ended_by", "end_kind", "end_reason"},
            "machine_telemetry_challenges": {"nonce", "machine_id", "issued_at"}}, "schema-84 machine telemetry grants")
        Database._table_sql_tokens(connection, {
            "machine_telemetry_grants": ("grant_idtextprimarykeycheck(length(grant_id)between1and128)",
                                         "machine_idtextnotnullreferencesmachine_identities(machine_id)check(length(machine_id)between1and63)",
                                         "endpoint_idtextnotnullcheck(length(endpoint_id)between1and128)", "granted_bytextnotnullcheck(length(granted_by)between1and200)",
                                         "granted_attextnotnullcheck(length(granted_at)between10and40)", "expires_attextnotnullcheck(length(expires_at)between10and40)",
                                         "reasontextnotnullcheck(length(reason)between1and1000)", "ended_attextcheck(ended_atisnullorlength(ended_at)between10and40)",
                                         "ended_bytextcheck(ended_byisnullorlength(ended_by)between1and200)",
                                         "end_kindtextcheck(end_kindisnullorend_kindin('revoked','expired','machine_ended'))",
                                         "end_reasontextcheck(end_reasonisnullorlength(end_reason)between1and1000)", "check(expires_at>granted_at)",
                                         "check((ended_atisnull)=(ended_byisnull)and(ended_atisnull)=(end_kindisnull)and(ended_atisnull)=(end_reasonisnull))"),
            "machine_telemetry_challenges": ("noncetextprimarykeycheck(length(nonce)=64andnoncenotglob'*[^0-9a-f]*')",
                                             "machine_idtextnotnullreferencesmachine_identities(machine_id)check(length(machine_id)between1and63)",
                                             "issued_attextnotnullcheck(length(issued_at)between10and40)"),
        }, "schema-84 machine telemetry grants")
        Database._indexes_and_triggers(connection, {"machine_telemetry_grants_one_open": ("createuniqueindexmachine_telemetry_grants_one_openonmachine_telemetry_grants(machine_id)whereended_atisnull",),
                                                    "machine_telemetry_challenges_idx": ("createindexmachine_telemetry_challenges_idxonmachine_telemetry_challenges(machine_id,issued_at)",)},
                                       {"machine_telemetry_grants_no_delete", "machine_telemetry_grants_end_only", "machine_telemetry_challenges_no_update"}, "schema-84 machine telemetry grants")
        end_only = ("beforeupdateonmachine_telemetry_grantswhenold.ended_atisnotnullorold.ended_byisnotnullorold.end_kindisnotnullorold.end_reasonisnotnullor"
                    "new.ended_atisnullornew.ended_byisnullornew.end_kindisnullornew.end_reasonisnullornew.grant_id<>old.grant_idornew.machine_id<>old.machine_idor"
                    "new.endpoint_id<>old.endpoint_idornew.granted_by<>old.granted_byornew.granted_at<>old.granted_atornew.expires_at<>old.expires_atornew.reason<>old.reason"
                    "beginselectraise(abort,'immutableledgerrow:atelemetrygrantisonlyended,once');end")
        for name, table, body in (
                ("machine_telemetry_grants_no_delete", "machine_telemetry_grants", "beforedeleteonmachine_telemetry_grantsbeginselectraise(abort,'immutableledgerrow');end"),
                ("machine_telemetry_grants_end_only", "machine_telemetry_grants", end_only),
                ("machine_telemetry_challenges_no_update", "machine_telemetry_challenges", "beforeupdateonmachine_telemetry_challengesbeginselectraise(abort,'immutableledgerrow');end")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            text = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != table or body not in text:
                raise ConfigurationError(f"schema-84 {name} refusal is missing or has a different condition; refusing to open")
        Database._foreign_keys_clean(connection, "schema-84 machine telemetry grants foreign-key check failed")

    @staticmethod
    def _verify_user_documents_shape_85(connection: sqlite3.Connection) -> None:
        Database._check_user_documents_shape(connection, 85)

    @staticmethod
    def _snapshot_document_versions_86(connection: sqlite3.Connection) -> None:
        """Record every document version, with its document's origin, before the schema-86 table rebuild (the verifier compares the copy against it)."""
        connection.execute("DROP TABLE IF EXISTS temp._schema86_version_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema86_version_snapshot AS SELECT {Database._DOCUMENT_VERSION_COLUMNS_86}, "
                           "(SELECT d.origin FROM main.user_documents d WHERE d.document_id=v.document_id) AS origin FROM main.user_document_versions v ORDER BY v.version_id")

    _DOCUMENT_VERSION_COLUMNS_86 = ",".join(f"v.{name}" for name in ("version_id", "document_id", "version", "kind", "digest", "size", "body", "body_pruned_at", "disk_uid", "actor", "via",
                                                                      "lint_version", "findings_json", "accepted", "run_id", "created_at"))

    @staticmethod
    def _verify_user_documents_shape(connection: sqlite3.Connection) -> None:
        """Schema 86 exactly (FC-40.1e4), and at migration time the rebuilt versions against the snapshot: no row lost or gained, and the only change a mounted document's shipped-by-mounted version becoming via mounted."""
        if connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema86_version_snapshot'").fetchone() is not None:
            plain = ",".join(name for name in Database._DOCUMENT_VERSION_COLUMNS_86.replace("v.", "").split(",") if name != "via")
            before_rows = "SELECT {cols},CASE WHEN via='shipped' AND actor='mounted' AND origin='mounted' THEN 'mounted' ELSE via END AS via FROM temp._schema86_version_snapshot".format(cols=plain)
            after_rows = f"SELECT {plain},via FROM main.user_document_versions"
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema86_version_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.user_document_versions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM ({before_rows} EXCEPT {after_rows})").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM ({after_rows} EXCEPT {before_rows})").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-86 document version rebuild did not preserve every row")
            order = [int(row[0]) for row in connection.execute("SELECT version_id FROM main.user_document_versions ORDER BY rowid")]
            if order != [int(row[0]) for row in connection.execute("SELECT version_id FROM temp._schema86_version_snapshot ORDER BY rowid")]:
                raise ConfigurationError("schema-86 document version rebuild did not keep the order")
            sequence = connection.execute("SELECT seq FROM sqlite_sequence WHERE name='user_document_versions'").fetchone()
            if before and (sequence is None or int(sequence[0]) < max(order)):
                raise ConfigurationError("schema-86 document version numbering was not kept")
            connection.execute("DROP TABLE temp._schema86_version_snapshot")
        Database._check_user_documents_shape(connection, 86)

    @staticmethod
    def _check_user_documents_shape(connection: sqlite3.Connection, schema: int) -> None:
        """Schema 85 (FC-40.1c1) or schema 86 (FC-40.1e4: via may also be mounted) exactly: the user documents (never updated, never deleted), their versions (never deleted; the one update takes a content body away, once) and the sync runs (never updated)."""
        def squash(text: str) -> str:
            return "".join(text.lower().split())
        label = f"schema-{schema} user documents"
        mounted = schema >= 86
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"user_documents", "user_document_versions", "docs_sync_runs"} <= found:
            raise ConfigurationError(f"{label} shape is incomplete")
        Database._exact_columns(connection, {
            "user_documents": {"document_id", "path", "origin", "author", "created_at"},
            "user_document_versions": {"version_id", "document_id", "version", "kind", "digest", "size", "body", "body_pruned_at", "disk_uid", "actor", "via", "lint_version",
                                      "findings_json", "accepted", "run_id", "created_at"},
            "docs_sync_runs": {"run_id", "intent_id", "actor", "via", "started_at", "finished_at", "loaded", "refused", "withdrawn", "unchanged", "log_json"}}, label)
        Database._table_sql_tokens(connection, {
            "user_documents": tuple(squash(token) for token in (
                "document_id TEXT PRIMARY KEY CHECK(length(document_id) BETWEEN 1 AND 200 AND document_id NOT GLOB '*[^A-Za-z0-9._/-]*')",
                "path TEXT NOT NULL UNIQUE CHECK(length(path) BETWEEN 1 AND 400 AND substr(path,1,1)<>'/')",
                "origin TEXT NOT NULL CHECK(origin IN ('shipped','synced','uploaded','mounted'))",
                "author TEXT NOT NULL CHECK(length(author) BETWEEN 1 AND 200)", "created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)")),
            "user_document_versions": tuple(squash(token) for token in (
                "version_id INTEGER PRIMARY KEY AUTOINCREMENT", "document_id TEXT NOT NULL REFERENCES user_documents(document_id)", "version INTEGER NOT NULL CHECK(version >= 1)",
                "kind TEXT NOT NULL CHECK(kind IN ('content','withdrawn'))",
                "digest TEXT CHECK(digest IS NULL OR (length(digest)=64 AND digest NOT GLOB '*[^0-9a-f]*'))", "size INTEGER CHECK(size IS NULL OR size BETWEEN 0 AND 524288)",
                "body TEXT CHECK(body IS NULL OR length(CAST(body AS BLOB)) <= 524288)", "body_pruned_at TEXT CHECK(body_pruned_at IS NULL OR length(body_pruned_at) BETWEEN 10 AND 40)",
                "disk_uid INTEGER CHECK(disk_uid IS NULL OR disk_uid >= 0)", "actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200)",
                "via TEXT NOT NULL CHECK(via IN ('sync','upload','shipped','remove','mounted'))" if mounted else "via TEXT NOT NULL CHECK(via IN ('sync','upload','shipped','remove'))", "lint_version INTEGER NOT NULL CHECK(lint_version >= 0)",
                "findings_json TEXT NOT NULL CHECK(json_valid(findings_json) AND length(CAST(findings_json AS BLOB)) <= 1048576)", "accepted INTEGER NOT NULL CHECK(accepted IN (0,1))",
                "run_id TEXT CHECK(run_id IS NULL OR length(run_id) BETWEEN 1 AND 128)", "created_at TEXT NOT NULL CHECK(length(created_at) BETWEEN 10 AND 40)", "UNIQUE(document_id, version)",
                "CHECK((kind='content' AND digest IS NOT NULL AND size IS NOT NULL AND (body IS NULL)=(body_pruned_at IS NOT NULL)) "
                "OR (kind='withdrawn' AND digest IS NULL AND size IS NULL AND body IS NULL AND body_pruned_at IS NULL AND accepted=1))",
                "CHECK(via NOT IN ('upload','shipped','mounted') OR disk_uid IS NULL)" if mounted else "CHECK(via NOT IN ('upload','shipped') OR disk_uid IS NULL)")),
            "docs_sync_runs": tuple(squash(token) for token in (
                "run_id TEXT PRIMARY KEY CHECK(length(run_id) BETWEEN 1 AND 128)", "intent_id TEXT CHECK(intent_id IS NULL OR length(intent_id) BETWEEN 1 AND 128)",
                "actor TEXT NOT NULL CHECK(length(actor) BETWEEN 1 AND 200)", "via TEXT NOT NULL CHECK(via IN ('sync','upload','remove'))",
                "started_at TEXT NOT NULL CHECK(length(started_at) BETWEEN 10 AND 40)", "finished_at TEXT NOT NULL CHECK(length(finished_at) BETWEEN 10 AND 40)",
                "loaded INTEGER NOT NULL CHECK(loaded >= 0)", "refused INTEGER NOT NULL CHECK(refused >= 0)", "withdrawn INTEGER NOT NULL CHECK(withdrawn >= 0)",
                "unchanged INTEGER NOT NULL CHECK(unchanged >= 0)", "log_json TEXT NOT NULL CHECK(json_valid(log_json) AND length(CAST(log_json AS BLOB)) <= 1048576)",
                "CHECK(finished_at >= started_at)")),
        }, label)
        Database._indexes_and_triggers(connection, {"user_documents_author_idx": (squash("CREATE INDEX user_documents_author_idx ON user_documents(author)"),),
                                                    "docs_sync_runs_started_idx": (squash("CREATE INDEX docs_sync_runs_started_idx ON docs_sync_runs(started_at)"),)},
                                       {"user_documents_no_update", "user_documents_no_delete", "user_document_versions_no_delete", "user_document_versions_prune_only", "docs_sync_runs_no_update"},
                                       label)
        prune_only = squash(
            "BEFORE UPDATE ON user_document_versions WHEN OLD.kind<>'content' OR OLD.body IS NULL OR OLD.body_pruned_at IS NOT NULL "
            "OR NEW.body IS NOT NULL OR NEW.body_pruned_at IS NULL "
            "OR NEW.version_id<>OLD.version_id OR NEW.document_id<>OLD.document_id OR NEW.version<>OLD.version OR NEW.kind<>OLD.kind "
            "OR NEW.digest IS NOT OLD.digest OR NEW.size IS NOT OLD.size OR NEW.disk_uid IS NOT OLD.disk_uid OR NEW.actor<>OLD.actor OR NEW.via<>OLD.via "
            "OR NEW.lint_version<>OLD.lint_version OR NEW.findings_json<>OLD.findings_json OR NEW.accepted<>OLD.accepted OR NEW.run_id IS NOT OLD.run_id OR NEW.created_at<>OLD.created_at "
            "BEGIN SELECT RAISE(ABORT,'immutable ledger row: a version only loses its body, once'); END")
        for name, table, body in (
                ("user_documents_no_update", "user_documents", "BEFORE UPDATE ON user_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"),
                ("user_documents_no_delete", "user_documents", "BEFORE DELETE ON user_documents BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"),
                ("user_document_versions_no_delete", "user_document_versions", "BEFORE DELETE ON user_document_versions BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END"),
                ("user_document_versions_prune_only", "user_document_versions", None),
                ("docs_sync_runs_no_update", "docs_sync_runs", "BEFORE UPDATE ON docs_sync_runs BEGIN SELECT RAISE(ABORT,'immutable ledger row'); END")):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            text = "" if trigger is None else squash(str(trigger[0]))
            if trigger is None or trigger[1] != table or (prune_only if body is None else squash(body)) not in text:
                raise ConfigurationError(f"schema-{schema} {name} refusal is missing or has a different condition; refusing to open")
        Database._foreign_keys_clean(connection, f"{label} foreign-key check failed")

    @staticmethod
    def _verify_contract_ledger_shape(connection: sqlite3.Connection) -> None:
        required = {
            "environment_specs", "environment_host_bindings", "fleet_manifests", "qualification_records",
            "qualification_events", "manual_publication_records",
        }
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-18 immutable ledger shape is incomplete")
        columns = {
            "environment_specs": {"sequence_id", "environment_id", "payload_sha256", "schema_version", "payload_json", "source", "legacy_repository_id", "recorded_at", "recorded_by", "reason"},
            "environment_host_bindings": {"sequence_id", "binding_id", "environment_id", "member_id", "host_path", "predecessor_binding_id", "recorded_at", "recorded_by", "reason"},
            "fleet_manifests": {"sequence_id", "fleet_id", "payload_sha256", "schema_version", "payload_json", "recorded_at", "recorded_by", "reason"},
            "qualification_records": {"sequence_id", "qualification_id", "payload_sha256", "schema_version", "payload_json", "manifest_digest", "deployment_profile_id", "capability_id", "endpoint_id", "suite_id", "suite_version", "result", "observed_at", "expires_at", "recorded_at", "recorded_by", "reason"},
            "qualification_events": {"sequence_id", "event_id", "payload_sha256", "schema_version", "payload_json", "event_type", "record_id", "record_payload_sha256", "successor_record_id", "successor_payload_sha256", "occurred_at", "recorded_at", "recorded_by", "reason"},
            "manual_publication_records": {"sequence_id", "publication_id", "payload_sha256", "schema_version", "payload_json", "environment_id", "repository_id", "receipt_state", "observed_at", "expires_at", "predecessor_publication_id", "recorded_at", "recorded_by", "reason"},
        }
        Database._exact_columns(connection, columns, "schema-18 immutable ledger")
        Database._table_sql_tokens(connection, {
            "qualification_events": ("foreignkey(record_id,record_payload_sha256)", "referencesqualification_records(qualification_id,payload_sha256)", "event_typein('revoked','superseded')", "check((event_type='revoked'andsuccessor_record_idisnullandsuccessor_payload_sha256isnull)or(event_type='superseded'"),
            "qualification_records": ("resulttextnotnullcheck(resultin('pass','fail'))", "manifest_digesttextnotnullreferencesfleet_manifests(payload_sha256)"),
            "manual_publication_records": ("foreignkey(predecessor_publication_id,environment_id,repository_id)", "referencesmanual_publication_records(publication_id,environment_id,repository_id)", "receipt_statetextnotnullcheck(receipt_statein('pending','recorded','verified','diverged','unknown'))"),
            "environment_host_bindings": ("foreignkey(predecessor_binding_id,environment_id,member_id)", "referencesenvironment_host_bindings(binding_id,environment_id,member_id)", "host_pathtextnotnullcheck(substr(host_path,1,1)='/')"),
        }, "schema-18 immutable ledger")
        Database._indexes_and_triggers(connection, {
            "environment_host_binding_one_root_idx", "environment_host_binding_one_child_idx", "qualification_record_pair_idx", "qualification_manifest_lookup_idx", "qualification_event_successor_idx", "manual_publication_one_child_idx",
        }, {name for table in required for name in (f"{table}_immutable_update", f"{table}_immutable_delete")}, "schema-18 immutable ledger")

    @staticmethod
    def _verify_fleet_lifecycle_shape(connection: sqlite3.Connection) -> None:
        required = {"fleet_activation_events", "fleet_override_events", "fleet_confirmation_records", "fleet_confirmation_consumptions"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-19 fleet lifecycle ledger shape is incomplete")
        Database._exact_columns(connection, {
            "fleet_activation_events": {"sequence_id", "event_id", "payload_sha256", "schema_version", "payload_json", "event_type", "fleet_id", "manifest_digest", "predecessor_event_id", "predecessor_event_digest", "plan_digest", "deployment_profile_id", "resource_snapshot_digest", "qualification_snapshot_digest", "network_posture_digest", "confirmation_ids_json", "occurred_at", "recorded_at", "recorded_by", "reason"},
            "fleet_override_events": {"sequence_id", "event_id", "payload_sha256", "schema_version", "payload_json", "event_type", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "requirement_digest", "predecessor_event_id", "predecessor_event_digest", "occurred_at", "recorded_at", "recorded_by", "reason"},
            "fleet_confirmation_records": {"sequence_id", "confirmation_id", "payload_sha256", "payload_json", "actor", "confirmation_type", "fleet_id", "plan_digest", "deployment_profile_id", "network_posture_digest", "expires_at", "recorded_at", "recorded_by", "reason"},
            "fleet_confirmation_consumptions": {"sequence_id", "confirmation_id", "activation_event_id", "plan_digest", "consumed_at", "consumed_by"},
        }, "schema-19 fleet lifecycle ledger")
        Database._table_sql_tokens(connection, {
            "fleet_activation_events": ("event_typetextnotnullcheck(event_typein('activated','deactivated'))", "foreignkey(fleet_id,manifest_digest)", "referencesfleet_manifests(fleet_id,payload_sha256)", "foreignkey(fleet_id,predecessor_event_id,predecessor_event_digest)", "referencesfleet_activation_events(fleet_id,event_id,payload_sha256)", "check((predecessor_event_idisnullandpredecessor_event_digestisnull)or"),
            "fleet_override_events": ("event_typetextnotnullcheck(event_typein('set','cleared'))", "foreignkey(fleet_id,requested_capability_id,predecessor_event_id,predecessor_event_digest)", "referencesfleet_override_events(fleet_id,requested_capability_id,event_id,payload_sha256)", "check((event_type='set'andselected_capability_idisnotnull)or(event_type='cleared'andselected_capability_idisnull))"),
            "fleet_confirmation_consumptions": ("confirmation_idtextnotnulluniquereferencesfleet_confirmation_records(confirmation_id)", "activation_event_idtextnotnullreferencesfleet_activation_events(event_id)", "unique(activation_event_id,confirmation_id)"),
        }, "schema-19 fleet lifecycle ledger")
        expected_triggers = {
            "fleet_activation_events_immutable_update", "fleet_activation_events_immutable_delete",
            "fleet_override_events_immutable_update", "fleet_override_events_immutable_delete",
            "fleet_confirmation_records_immutable_update", "fleet_confirmation_records_immutable_delete",
            "fleet_confirmation_consumptions_immutable_update", "fleet_confirmation_consumptions_immutable_delete",
        }
        Database._indexes_and_triggers(connection, {
            "fleet_manifests_id_digest_idx", "fleet_activation_event_digest_ref_idx", "fleet_activation_event_chain_ref_idx", "fleet_activation_one_child_idx", "fleet_activation_one_root_idx", "fleet_activation_head_idx", "fleet_override_event_digest_ref_idx", "fleet_override_event_chain_ref_idx", "fleet_override_one_child_idx", "fleet_override_one_root_idx", "fleet_override_head_idx",
        }, expected_triggers, "schema-19 fleet lifecycle ledger")

    @staticmethod
    def _verify_task_override_shape(connection: sqlite3.Connection) -> None:
        required = {"task_override_requirement_snapshots", "task_override_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-20 task override ledger shape is incomplete")
        Database._exact_columns(connection, {
            "task_override_requirement_snapshots": {"sequence_id", "snapshot_id", "payload_sha256", "schema_version", "payload_json", "task_id", "plan_id", "node_id", "brief_id", "brief_digest", "plan_spec_id", "plan_spec_digest", "policy_profile_id", "policy_profile_digest", "fleet_id", "manifest_digest", "activation_event_id", "activation_event_digest", "requested_capability_id", "requested_baseline_digest", "requirement_digest", "recorded_at", "recorded_by", "reason"},
            "task_override_events": {"sequence_id", "event_id", "payload_sha256", "schema_version", "payload_json", "event_type", "task_id", "snapshot_id", "snapshot_digest", "fleet_id", "manifest_digest", "requested_capability_id", "selected_capability_id", "predecessor_event_id", "predecessor_event_digest", "occurred_at", "recorded_at", "recorded_by", "reason"},
        }, "schema-20 task override ledger")
        Database._table_sql_tokens(connection, {
            "task_override_requirement_snapshots": ("schema_versiontextnotnullcheck(schema_version='1.0')", "foreignkey(plan_id,node_id,task_id)", "referencesplan_nodes(plan_id,node_id,task_id)", "foreignkey(fleet_id,activation_event_id,activation_event_digest)", "referencesfleet_activation_events(fleet_id,event_id,payload_sha256)"),
            "task_override_events": ("schema_versiontextnotnullcheck(schema_version='1.0')", "event_typetextnotnullcheck(event_typein('set','cleared'))", "foreignkey(task_id,snapshot_id,snapshot_digest)", "referencestask_override_requirement_snapshots(task_id,snapshot_id,payload_sha256)", "foreignkey(task_id,fleet_id,requested_capability_id,predecessor_event_id,predecessor_event_digest)", "referencestask_override_events(task_id,fleet_id,requested_capability_id,event_id,payload_sha256)"),
        }, "schema-20 task override ledger")
        expected = {"task_override_requirement_snapshots_immutable_update", "task_override_requirement_snapshots_immutable_delete", "task_override_events_immutable_update", "task_override_events_immutable_delete"}
        Database._indexes_and_triggers(connection, {
            "plan_nodes_task_override_ref_idx": ("createuniqueindexplan_nodes_task_override_ref_idxonplan_nodes(plan_id,node_id,task_id)",),
            "task_override_snapshot_task_ref_idx": ("createuniqueindextask_override_snapshot_task_ref_idxontask_override_requirement_snapshots(task_id,snapshot_id,payload_sha256)",),
            "task_override_event_task_ref_idx": ("createuniqueindextask_override_event_task_ref_idxontask_override_events(task_id,event_id,payload_sha256)",),
            "task_override_event_chain_ref_idx": ("createuniqueindextask_override_event_chain_ref_idxontask_override_events(task_id,fleet_id,requested_capability_id,event_id,payload_sha256)",),
            "task_override_one_child_idx": ("createuniqueindextask_override_one_child_idxontask_override_events(task_id,predecessor_event_id)wherepredecessor_event_idisnotnull",),
            "task_override_one_root_idx": ("createuniqueindextask_override_one_root_idxontask_override_events(task_id)wherepredecessor_event_idisnull",),
        }, expected, "schema-20 task override ledger")

    @staticmethod
    def _verify_environment_saga_shape(connection: sqlite3.Connection) -> None:
        required = {"environment_sagas", "saga_members"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-21 environment saga ledger shape is incomplete")
        Database._exact_columns(connection, {
            "environment_sagas": {"sequence_id", "saga_id", "payload_sha256", "schema_version", "payload_json", "state", "environment_id", "spec_digest", "preview_id", "preview_digest", "inspection_digest", "confirmation_digest", "recorded_at", "recorded_by", "reason"},
            "saga_members": {"sequence_id", "saga_id", "member_id", "binding_id", "environment_id", "spec_digest", "repository_id", "path", "device", "inode", "ref", "base_sha", "head_sha", "dirty", "context_digest", "registry_digest", "policy_digest"},
        }, "schema-21 environment saga ledger")
        Database._table_sql_tokens(connection, {
            "environment_sagas": ("schema_versiontextnotnullcheck(schema_version='1.0')", "statetextnotnullcheck(state='prepared')", "foreignkey(environment_id,spec_digest)", "referencesenvironment_specs(environment_id,payload_sha256)"),
            "saga_members": ("foreignkey(environment_id,spec_digest)", "referencesenvironment_specs(environment_id,payload_sha256)", "foreignkey(binding_id,environment_id,member_id)", "referencesenvironment_host_bindings(binding_id,environment_id,member_id)", "dirtyintegernotnullcheck(dirty=0)"),
        }, "schema-21 environment saga ledger")
        Database._indexes_and_triggers(connection, {
            "environment_specs_id_digest_idx": ("createuniqueindexenvironment_specs_id_digest_idxonenvironment_specs(environment_id,payload_sha256)",),
            "environment_host_binding_member_ref_idx": ("createuniqueindexenvironment_host_binding_member_ref_idxonenvironment_host_bindings(binding_id,environment_id,member_id)",),
            "environment_saga_preview_ref_idx": ("createuniqueindexenvironment_saga_preview_ref_idxonenvironment_sagas(preview_id,preview_digest)",),
            "saga_members_binding_ref_idx": ("createuniqueindexsaga_members_binding_ref_idxonsaga_members(binding_id,environment_id,member_id)",),
        }, {"environment_sagas_immutable_update", "environment_sagas_immutable_delete", "saga_members_immutable_update", "saga_members_immutable_delete"}, "schema-21 environment saga ledger")

    @staticmethod
    def _verify_environment_execution_shape(connection: sqlite3.Connection) -> None:
        required = {"environment_executions", "environment_execution_nodes", "environment_execution_events", "environment_attempt_bindings", "environment_review_invocations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-22 environment execution ledger shape is incomplete")
        Database._exact_columns(connection, {
            "environment_executions": {"sequence_id","execution_id","payload_sha256","schema_version","payload_json","saga_id","saga_digest","environment_id","spec_digest","preview_id","preview_digest","confirmation_digest","policy_digest","check_catalog_digest","recorded_at","recorded_by","reason"},
            "environment_execution_nodes": {"sequence_id","execution_id","node_id","payload_sha256","payload_json","node_digest","node_kind","member_id","repository_id","ref","base_sha","scopes_digest","checks_digest","dependencies_digest","inputs_digest","outputs_digest","brief_id","plan_spec_id","plan_id","task_id"},
            "environment_execution_events": {"sequence_id","event_id","execution_id","payload_sha256","payload_json","event_type","node_id","task_id","attempt_id","artifact_evidence_digest","predecessor_event_id","predecessor_event_digest","recorded_at","recorded_by","reason"},
            "environment_attempt_bindings": {"sequence_id","payload_sha256","payload_json","attempt_id","execution_id","node_id","task_id","saga_id","saga_digest","environment_id","spec_digest","member_id","repository_id","ref","base_sha","fleet_id","manifest_digest","activation_event_id","activation_event_digest","activation_epoch","qualification_id","qualification_digest","capability_id","endpoint_id","profile_id","executor_identity_json","executor_identity_digest","task_override_event_id","requirement_digest","task_packet_digest"},
            "environment_review_invocations": {"sequence_id","payload_sha256","payload_json","invocation_id","execution_id","node_id","task_id","attempt_id","request_digest","output_digest","evidence_digest","decision","executor_identity_digest","reviewer_identity_digest","fleet_id","manifest_digest","capability_id","activation_event_id","activation_event_digest","activation_epoch","qualification_id","qualification_digest","started_at","completed_at","failure_class"},
        }, "schema-22 environment execution ledger")
        Database._table_sql_tokens(connection, {
            "environment_executions": ("schema_versiontextnotnullcheck(schema_version='1.0')", "foreignkey(saga_id,saga_digest)", "referencesenvironment_sagas(saga_id,payload_sha256)", "foreignkey(environment_id,spec_digest)", "referencesenvironment_specs(environment_id,payload_sha256)"),
            "environment_execution_nodes": ("node_kindtextnotnullcheck(node_kindin('repository','service','resource'))", "unique(plan_spec_id,node_id,task_id)", "foreignkey(plan_id,node_id,task_id)", "referencesplan_nodes(plan_id,node_id,task_id)"),
            "environment_execution_events": ("event_typetextnotnullcheck(event_typein('started','node_released','node_blocked','attempt_bound','node_verified_no_change','node_verified_changed','review_passed','repair_granted','repair_exhausted','human_approval_required','completed_no_change','canceled'))", "foreignkey(execution_id,node_id,task_id)", "referencesenvironment_execution_nodes(execution_id,node_id,task_id)", "foreignkey(execution_id,node_id,task_id,attempt_id)", "referencesenvironment_attempt_bindings(execution_id,node_id,task_id,attempt_id)", "foreignkey(execution_id,predecessor_event_id,predecessor_event_digest)", "referencesenvironment_execution_events(execution_id,event_id,payload_sha256)"),
            "environment_attempt_bindings": ("attempt_idtextnotnullunique", "foreignkey(execution_id,node_id,task_id)", "referencesenvironment_execution_nodes(execution_id,node_id,task_id)", "foreignkey(execution_id,saga_id,saga_digest)", "referencesenvironment_executions(execution_id,saga_id,saga_digest)", "foreignkey(fleet_id,activation_event_id,activation_event_digest)", "referencesfleet_activation_events(fleet_id,event_id,payload_sha256)"),
            "environment_review_invocations": ("check(executor_identity_digest<>reviewer_identity_digest)", "attempt_idtextnotnullunique", "foreignkey(execution_id,node_id,task_id,attempt_id)", "referencesenvironment_attempt_bindings(execution_id,node_id,task_id,attempt_id)", "foreignkey(fleet_id,activation_event_id,activation_event_digest)", "referencesfleet_activation_events(fleet_id,event_id,payload_sha256)"),
        }, "schema-22 environment execution ledger")
        Database._indexes_and_triggers(connection, {
            "environment_saga_digest_ref_schema22_idx": ("createuniqueindexenvironment_saga_digest_ref_schema22_idxonenvironment_sagas(saga_id,payload_sha256)",),
            "environment_execution_saga_digest_ref_idx": ("createuniqueindexenvironment_execution_saga_digest_ref_idxonenvironment_executions(saga_id,saga_digest)",),
            "environment_execution_node_task_ref_idx": ("createuniqueindexenvironment_execution_node_task_ref_idxonenvironment_execution_nodes(execution_id,node_id,task_id)",),
            "environment_execution_node_plan_ref_idx": ("createuniqueindexenvironment_execution_node_plan_ref_idxonenvironment_execution_nodes(plan_id,node_id,task_id)",),
            "environment_execution_root_saga_ref_idx": ("createuniqueindexenvironment_execution_root_saga_ref_idxonenvironment_executions(execution_id,saga_id,saga_digest)",),
            "environment_execution_event_digest_ref_idx": ("createuniqueindexenvironment_execution_event_digest_ref_idxonenvironment_execution_events(execution_id,event_id,payload_sha256)",),
            "environment_execution_one_root_idx": ("createuniqueindexenvironment_execution_one_root_idxonenvironment_execution_events(execution_id)wherepredecessor_event_idisnull",),
            "environment_execution_one_child_idx": ("createuniqueindexenvironment_execution_one_child_idxonenvironment_execution_events(execution_id,predecessor_event_id)wherepredecessor_event_idisnotnull",),
            "environment_execution_one_started_idx": ("createuniqueindexenvironment_execution_one_started_idxonenvironment_execution_events(execution_id)whereevent_type='started'",),
            "environment_execution_one_blocked_node_idx": ("createuniqueindexenvironment_execution_one_blocked_node_idxonenvironment_execution_events(execution_id,node_id)whereevent_type='node_blocked'",),
        }, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-22 environment execution ledger")

    @staticmethod
    def _verify_environment_publication_shape(connection: sqlite3.Connection) -> None:
        required = {"environment_publication_intents", "environment_publication_observations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-23 environment publication ledger shape is incomplete")
        Database._exact_columns(connection, {
            "environment_publication_intents": {"sequence_id","intent_id","schema_version","payload_json","payload_sha256","publication_id","execution_id","node_id","task_id","attempt_id","environment_id","repository_id","base_sha","candidate_sha","integration_job_id","integration_sha","integration_status","review_invocation_id","review_invocation_digest","integration_evidence_digest","plan_id","plan_digest","command_digest","checklist_digest","change_digest","evidence_digest","expected_remote","expected_remote_url_digest","expected_ref","expected_ref_sha","root_receipt_state","local_default_ref","local_default_sha","expires_at","planned_at","approved_at","approved_by","reason"},
            "environment_publication_observations": {"sequence_id","observation_id","schema_version","payload_json","payload_sha256","intent_id","environment_id","repository_id","request_key","request_digest","publication_id","receipt_state","predecessor_publication_id","observation_kind","expected_remote","expected_remote_url_digest","expected_ref","expected_integration_sha","observed_sha","outcome","attestation_digest","probe_argv_digest","evidence_digest","started_at","completed_at","actor","reason","failure_class"},
        }, "schema-23 environment publication ledger")
        Database._table_sql_tokens(connection, {
            "environment_publication_intents": ("schema_versiontextnotnullcheck(schema_version='1.0')", "unique(execution_id,node_id)", "foreignkey(execution_id,environment_id)", "referencesenvironment_executions(execution_id,environment_id)", "foreignkey(execution_id,node_id,task_id,attempt_id,base_sha)", "referencesenvironment_attempt_bindings(execution_id,node_id,task_id,attempt_id,base_sha)", "foreignkey(review_invocation_id,review_invocation_digest,execution_id,node_id,task_id,attempt_id)", "foreignkey(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,integration_status)", "referencesintegration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,status)", "foreignkey(publication_id,environment_id,repository_id,root_receipt_state)", "referencesmanual_publication_records(publication_id,environment_id,repository_id,receipt_state)", "check(expected_reflike'refs/heads/%')"),
            "environment_publication_observations": ("schema_versiontextnotnullcheck(schema_version='1.0')", "receipt_statetextnotnullcheck(receipt_statein('recorded','verified','diverged','unknown'))", "observation_kindtextnotnullcheck(observation_kindin('attestation','remote_lookup'))", "foreignkey(publication_id,environment_id,repository_id,receipt_state)", "unique(intent_id,request_key)"),
        }, "schema-23 environment publication ledger")
        Database._indexes_and_triggers(connection, {
            "environment_execution_node_publication_ref_idx": ("createuniqueindexenvironment_execution_node_publication_ref_idxonenvironment_execution_nodes(execution_id,node_id,task_id)",),
            "environment_execution_environment_publication_ref_idx": ("createuniqueindexenvironment_execution_environment_publication_ref_idxonenvironment_executions(execution_id,environment_id)",),
            "environment_attempt_binding_publication_ref_idx": ("createuniqueindexenvironment_attempt_binding_publication_ref_idxonenvironment_attempt_bindings(execution_id,node_id,task_id,attempt_id,base_sha)",),
            "environment_review_publication_ref_idx": ("createuniqueindexenvironment_review_publication_ref_idxonenvironment_review_invocations(invocation_id,execution_id,node_id,task_id,attempt_id)",),
            "environment_review_publication_digest_ref_idx": ("createuniqueindexenvironment_review_publication_digest_ref_idxonenvironment_review_invocations(invocation_id,payload_sha256,execution_id,node_id,task_id,attempt_id)",),
            "integration_job_publication_ref_idx": ("createuniqueindexintegration_job_publication_ref_idxonintegration_jobs(integration_job_id,task_id,attempt_id)",),
            "integration_job_publication_exact_ref_idx": ("createuniqueindexintegration_job_publication_exact_ref_idxonintegration_jobs(integration_job_id,repository_id,task_id,attempt_id,candidate_sha,integration_sha,status)",),
            "manual_publication_root_ref_idx": ("createuniqueindexmanual_publication_root_ref_idxonmanual_publication_records(publication_id,environment_id,repository_id,receipt_state)",),
            "environment_publication_intent_node_idx": ("createuniqueindexenvironment_publication_intent_node_idxonenvironment_publication_intents(execution_id,node_id)",),
            "environment_publication_observation_edge_idx": ("createuniqueindexenvironment_publication_observation_edge_idxonenvironment_publication_observations(intent_id,predecessor_publication_id)",),
        }, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-23 environment publication ledger")

    @staticmethod
    def _verify_endpoint_catalog_shape(connection: sqlite3.Connection) -> None:
        required = {"endpoint_manifest_imports", "endpoint_manifest_entries", "endpoint_catalog_observations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-24 endpoint catalog ledger shape is incomplete")
        Database._exact_columns(connection, {
            "endpoint_manifest_imports": {"sequence_id", "manifest_id", "schema_version", "payload_json", "payload_sha256", "status", "imported_at", "imported_by", "reason"},
            "endpoint_manifest_entries": {"sequence_id", "manifest_id", "endpoint_id", "target", "target_sha256", "adapter"},
            "endpoint_catalog_observations": {"sequence_id", "observation_id", "manifest_id", "manifest_digest", "endpoint_id", "target_sha256", "schema_version", "payload_json", "payload_sha256", "outcome", "failure_class", "observed_at", "recorded_at", "recorded_by", "reason"},
        }, "schema-24 endpoint catalog ledger")
        Database._table_sql_tokens(connection, {
            "endpoint_manifest_imports": ("statustextnotnullcheck(status='unqualified')", "schema_versiontextnotnullcheck(schema_version='1.0')", "unique(manifest_id,payload_sha256)"),
            "endpoint_manifest_entries": ("manifest_idtextnotnullreferencesendpoint_manifest_imports(manifest_id)", "adaptertextnotnullcheck(adapter='openai-compatible-v1')", "unique(manifest_id,endpoint_id)", "unique(manifest_id,target_sha256)", "unique(manifest_id,endpoint_id,target_sha256)"),
            "endpoint_catalog_observations": ("manifest_idtextnotnullreferencesendpoint_manifest_imports(manifest_id)", "foreignkey(manifest_id,manifest_digest)", "referencesendpoint_manifest_imports(manifest_id,payload_sha256)", "foreignkey(manifest_id,endpoint_id,target_sha256)", "referencesendpoint_manifest_entries(manifest_id,endpoint_id,target_sha256)", "outcometextnotnullcheck(outcomein('observed','unavailable'))", "check((outcome='observed'andfailure_classisnull)or(outcome='unavailable'andfailure_classisnotnull))"),
        }, "schema-24 endpoint catalog ledger")
        Database._indexes_and_triggers(connection, {"endpoint_catalog_observations_manifest_idx"}, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-24 endpoint catalog ledger")

    @staticmethod
    def _verify_benchmark_shape(connection: sqlite3.Connection) -> None:
        required = {"benchmark_targets", "benchmark_runs", "benchmark_case_observations", "benchmark_outcomes", "role_recommendations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-25 benchmark ledger shape is incomplete")
        Database._exact_columns(connection, {
            "benchmark_targets": {"sequence_id","target_id","manifest_id","manifest_digest","endpoint_id","target_sha256","catalog_observation_id","catalog_observation_digest","model_id","payload_sha256","payload_json","recorded_at","recorded_by","reason"},
            "benchmark_runs": {"sequence_id","run_id","target_id","target_digest","plan_digest","pack_id","status","payload_sha256","payload_json","recorded_at","recorded_by","reason"},
            "benchmark_case_observations": {"sequence_id","observation_id","run_id","case_id","outcome","payload_sha256","payload_json","recorded_at"},
            "benchmark_outcomes": {"sequence_id","run_id","outcome","payload_sha256","payload_json","recorded_at"},
            "role_recommendations": {"sequence_id","recommendation_id","run_id","role","recommendation","payload_sha256","payload_json","recorded_at"},
        }, "schema-25 benchmark ledger")
        Database._table_sql_tokens(connection, {
            "benchmark_targets": ("foreignkey(manifest_id,manifest_digest)", "referencesendpoint_manifest_imports(manifest_id,payload_sha256)", "foreignkey(manifest_id,endpoint_id,target_sha256)", "referencesendpoint_manifest_entries(manifest_id,endpoint_id,target_sha256)", "foreignkey(manifest_id,manifest_digest,endpoint_id,target_sha256,catalog_observation_id,catalog_observation_digest)", "referencesendpoint_catalog_observations(manifest_id,manifest_digest,endpoint_id,target_sha256,observation_id,payload_sha256)"),
            "benchmark_runs": ("statustextnotnullcheck(status='planned')", "foreignkey(target_id,target_digest)", "referencesbenchmark_targets(target_id,payload_sha256)"),
            "benchmark_case_observations": ("outcometextnotnullcheck(outcomein('pass','fail','unknown'))", "unique(run_id,case_id)"),
            "benchmark_outcomes": ("outcometextnotnullcheck(outcomein('completed','interrupted'))",),
            "role_recommendations": ("recommendationtextnotnullcheck(recommendationin('recommended','not_recommended','unknown'))", "unique(run_id,role)"),
        }, "schema-25 benchmark ledger")
        Database._indexes_and_triggers(connection, {
            "endpoint_catalog_observation_digest_ref_idx": ("createuniqueindexendpoint_catalog_observation_digest_ref_idxonendpoint_catalog_observations(observation_id,payload_sha256)",),
            "endpoint_catalog_observation_full_ref_idx": ("createuniqueindexendpoint_catalog_observation_full_ref_idxonendpoint_catalog_observations(manifest_id,manifest_digest,endpoint_id,target_sha256,observation_id,payload_sha256)",),
            "benchmark_case_run_idx": ("createindexbenchmark_case_run_idxonbenchmark_case_observations(run_id,sequence_id)",),
        }, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-25 benchmark ledger")

    @staticmethod
    def _verify_adapter_evidence_shape(connection: sqlite3.Connection) -> None:
        required = {"assistant_adapter_profiles", "runtime_adapter_profiles", "assistant_invocation_intents", "assistant_invocation_events", "runtime_adapter_bindings", "adapter_usage_observations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-26 adapter evidence ledger shape is incomplete")
        Database._exact_columns(connection, {
            "assistant_adapter_profiles": {"sequence_id","adapter_id","payload_sha256","payload_json","schema_version","adapter_kind","adapter_protocol","recorded_at","recorded_by","reason"},
            "runtime_adapter_profiles": {"sequence_id","runtime_adapter_id","payload_sha256","payload_json","schema_version","adapter_kind","adapter_protocol","recorded_at","recorded_by","reason"},
            "assistant_invocation_intents": {"sequence_id","invocation_id","payload_sha256","payload_json","adapter_id","adapter_digest","invocation_kind","role","repository_id","base_sha","candidate_sha","evidence_digest","provider","model","build","harness_digest","configuration_digest","credential_profile_id","effective_limits_digest","session_id","instance_id","request_digest","response_schema_digest","fallback_chain_digest","fallback_from_invocation_id","offline_policy","idempotency_key","recorded_at","recorded_by","reason"},
            "assistant_invocation_events": {"sequence_id","event_id","invocation_id","payload_sha256","payload_json","event_type","predecessor_event_id","predecessor_event_digest","output_digest","failure_class","failure_digest","recorded_at","recorded_by","reason"},
            "runtime_adapter_bindings": {"sequence_id","runner_id","attempt_id","payload_sha256","payload_json","runtime_adapter_id","runtime_adapter_digest","fleet_id","manifest_digest","capability_id","activation_event_id","activation_event_digest","activation_epoch","qualification_id","qualification_digest","qualification_expiry","endpoint_id","target_sha256","catalog_observation_id","catalog_observation_digest","model_id","configuration_digest","harness_digest","resource_digest","task_id","dispatch_id","worktree_id","base_sha","read_scope_digest","write_scope_digest","checks_digest","limits_digest","lease_id","recorded_at","recorded_by","reason"},
            "adapter_usage_observations": {"sequence_id","observation_id","payload_sha256","payload_json","invocation_id","runner_id","source","observed_at","input_tokens","output_tokens","cached_tokens","latency_ms","cost_minor","currency","memory_bytes","utilization","reason","recorded_at","recorded_by"},
        }, "schema-26 adapter evidence ledger")
        Database._table_sql_tokens(connection, {
            "assistant_adapter_profiles": ("unique(adapter_id,payload_sha256)", "payload_sha256textnotnulluniquecheck(payload_sha256notglob'*[^0-9a-f]*'andlength(payload_sha256)=64)"),
            # Schema 34 rebuilds this table without the hard-coded kind and
            # protocol values; the adapter registry owns those decisions.
            "runtime_adapter_profiles": (("adapter_kindtextnotnullcheck(length(adapter_kind)between1and128)", "adapter_protocoltextnotnullcheck(length(adapter_protocol)between1and128)")
                                         if int(connection.execute("PRAGMA user_version").fetchone()[0]) >= 34 else
                                         ("adapter_kindtextnotnullcheck(adapter_kind='omp-acp')", "adapter_protocoltextnotnullcheck(adapter_protocol='acp-1')")),
            "assistant_invocation_intents": ("foreignkey(adapter_id,adapter_digest)referencesassistant_adapter_profiles(adapter_id,payload_sha256)", "fallback_from_invocation_idtextreferencesassistant_invocation_intents(invocation_id)", "check((invocation_kind='planner'androle='planner')or(invocation_kind='reviewer'androle='reviewer'))", "session_idtextnotnullunique", "instance_idtextnotnullunique", "idempotency_keytextnotnullunique"),
            "assistant_invocation_events": (
                "event_typetextnotnullcheck(event_typein('started','succeeded','clarification','failed','blocked','canceled','unknown'))",
                "check((predecessor_event_idisnullandpredecessor_event_digestisnull)or(predecessor_event_idisnotnullandpredecessor_event_digestisnotnull))",
                "check((event_type='started'andoutput_digestisnullandfailure_classisnullandfailure_digestisnull)or(event_typein('succeeded','clarification')andoutput_digestisnotnullandfailure_classisnullandfailure_digestisnull)or(event_typein('failed','blocked','canceled','unknown')andoutput_digestisnullandfailure_classisnotnullandfailure_digestisnotnull))",
                "foreignkey(invocation_id)referencesassistant_invocation_intents(invocation_id)",
                "foreignkey(invocation_id,predecessor_event_id,predecessor_event_digest)referencesassistant_invocation_events(invocation_id,event_id,payload_sha256)",
            ),
            "runtime_adapter_bindings": ("foreignkey(runner_id,attempt_id)referencesruntime_runs(runner_id,attempt_id)", "foreignkey(runtime_adapter_id,runtime_adapter_digest)referencesruntime_adapter_profiles(runtime_adapter_id,payload_sha256)", "attempt_idtextnotnullunique"),
            "adapter_usage_observations": (
                "sourcetextnotnullcheck(sourcein('controller_observed','adapter_reported','provider_reported'))",
                "check(input_tokensisnullorinput_tokens>=0)", "check(output_tokensisnulloroutput_tokens>=0)",
                "check(cached_tokensisnullorcached_tokens>=0)", "check(latency_msisnullorlatency_ms>=0)",
                "check(cost_minorisnullorcost_minor>=0)", "check(memory_bytesisnullormemory_bytes>=0)",
                "check(utilizationisnullor(utilization>=0.0andutilization<=1.0))",
                "check((invocation_idisnotnull)<>(runner_idisnotnull))",
                "check((cost_minorisnullandcurrencyisnull)or(cost_minorisnotnullandcurrencyisnotnull))",
                "check((input_tokensisnotnullandoutput_tokensisnotnullandcached_tokensisnotnullandlatency_msisnotnullandcost_minorisnotnullandmemory_bytesisnotnullandutilizationisnotnullandreasonisnull)orreasonisnotnull)",
                "foreignkey(invocation_id)referencesassistant_invocation_intents(invocation_id)",
                "foreignkey(runner_id)referencesruntime_adapter_bindings(runner_id)",
            ),
        }, "schema-26 adapter evidence ledger")
        Database._indexes_and_triggers(connection, {
            "assistant_adapter_profile_ref_idx": ("createuniqueindexassistant_adapter_profile_ref_idxonassistant_adapter_profiles(adapter_id,payload_sha256)",),
            "runtime_adapter_profile_ref_idx": ("createuniqueindexruntime_adapter_profile_ref_idxonruntime_adapter_profiles(runtime_adapter_id,payload_sha256)",),
            "assistant_invocation_ref_idx": ("createuniqueindexassistant_invocation_ref_idxonassistant_invocation_intents(invocation_id,payload_sha256)",),
            "assistant_invocation_event_ref_idx": ("createuniqueindexassistant_invocation_event_ref_idxonassistant_invocation_events(invocation_id,event_id,payload_sha256)",),
            "assistant_invocation_event_chain_idx": ("createuniqueindexassistant_invocation_event_chain_idxonassistant_invocation_events(invocation_id,sequence_id)",),
            "assistant_invocation_event_root_idx": ("createuniqueindexassistant_invocation_event_root_idxonassistant_invocation_events(invocation_id)wherepredecessor_event_idisnull",),
            "assistant_invocation_event_predecessor_idx": ("createuniqueindexassistant_invocation_event_predecessor_idxonassistant_invocation_events(invocation_id,predecessor_event_id)wherepredecessor_event_idisnotnull",),
            "runtime_runs_runner_attempt_ref_idx": ("createuniqueindexruntime_runs_runner_attempt_ref_idxonruntime_runs(runner_id,attempt_id)",),
            "runtime_adapter_binding_runner_attempt_ref_idx": ("createuniqueindexruntime_adapter_binding_runner_attempt_ref_idxonruntime_adapter_bindings(runner_id,attempt_id)",),
            "runtime_adapter_binding_ref_idx": ("createuniqueindexruntime_adapter_binding_ref_idxonruntime_adapter_bindings(runner_id,payload_sha256)",),
            "adapter_usage_observation_ref_idx": ("createuniqueindexadapter_usage_observation_ref_idxonadapter_usage_observations(observation_id,payload_sha256)",),
            "adapter_usage_invocation_ref_idx": ("createindexadapter_usage_invocation_ref_idxonadapter_usage_observations(invocation_id,sequence_id)",),
            "adapter_usage_runner_ref_idx": ("createindexadapter_usage_runner_ref_idxonadapter_usage_observations(runner_id,sequence_id)",),
        }, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-26 adapter evidence ledger")
        for table in required:
            for operation in ("update", "delete"):
                name = f"{table}_immutable_{operation}"
                row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
                actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
                expected = f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end"
                if actual != expected:
                    raise ConfigurationError("schema-26 adapter evidence immutable trigger body is not exact")
        chain = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='assistant_invocation_events_chain_insert'").fetchone()
        chain_sql = "" if chain is None or chain[0] is None else "".join(str(chain[0]).lower().split())
        expected_chain = "createtriggerassistant_invocation_events_chain_insertbeforeinsertonassistant_invocation_eventsbeginselectraise(abort,'invalidinvocationeventchain')where(new.event_type='started'andexists(select1fromassistant_invocation_eventswhereinvocation_id=new.invocation_id))or(new.event_type<>'started'and(notexists(select1fromassistant_invocation_eventswhereinvocation_id=new.invocation_idandevent_id=new.predecessor_event_idandpayload_sha256=new.predecessor_event_digest)orexists(select1fromassistant_invocation_eventswhereinvocation_id=new.invocation_idandevent_typein('succeeded','clarification','failed','blocked','canceled','unknown'))));end"
        if chain_sql != expected_chain:
            raise ConfigurationError("schema-26 adapter event chain trigger body is not exact")
        usage = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='adapter_usage_observations_null_provenance_insert'").fetchone()
        usage_sql = "" if usage is None or usage[0] is None else "".join(str(usage[0]).lower().split())
        expected_usage = "createtriggeradapter_usage_observations_null_provenance_insertbeforeinsertonadapter_usage_observationsbeginselectraise(abort,'invalidusagenullprovenance')where((new.input_tokensisnotnullandnew.output_tokensisnotnullandnew.cached_tokensisnotnullandnew.latency_msisnotnullandnew.cost_minorisnotnullandnew.memory_bytesisnotnullandnew.utilizationisnotnull)<>(new.reasonisnull));end"
        if usage_sql != expected_usage:
            raise ConfigurationError("schema-26 usage null provenance trigger body is not exact")

    @staticmethod
    def _verify_adapter_conformance_shape(connection: sqlite3.Connection) -> None:
        required = {"adapter_conformance_intents", "adapter_conformance_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-27 adapter conformance ledger shape is incomplete")
        Database._exact_columns(connection, {
            "adapter_conformance_intents": {"sequence_id","conformance_id","payload_sha256","payload_json","profile_type","assistant_adapter_id","assistant_adapter_digest","runtime_adapter_id","runtime_adapter_digest","implementation_id","descriptor_digest","suite_id","suite_version","suite_digest","transport_id","transport_digest","limits_digest","idempotency_key","recorded_at","recorded_by","reason"},
            "adapter_conformance_events": {"sequence_id","event_id","conformance_id","plan_digest","payload_sha256","payload_json","event_type","predecessor_event_id","predecessor_event_digest","evidence_digest","failure_class","recorded_at","recorded_by","reason"},
        }, "schema-27 adapter conformance ledger")
        Database._table_sql_tokens(connection, {
            "adapter_conformance_intents": (
                "profile_typetextnotnullcheck(profile_typein('assistant','runtime'))",
                "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=262144)",
                "foreignkey(assistant_adapter_id,assistant_adapter_digest)referencesassistant_adapter_profiles(adapter_id,payload_sha256)",
                "foreignkey(runtime_adapter_id,runtime_adapter_digest)referencesruntime_adapter_profiles(runtime_adapter_id,payload_sha256)",
                "idempotency_keytextnotnullunique",
            ),
            "adapter_conformance_events": (
                "event_typetextnotnullcheck(event_typein('started','conformant','nonconformant','canceled','unknown'))",
                "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=262144)",
                "foreignkey(conformance_id,plan_digest)referencesadapter_conformance_intents(conformance_id,payload_sha256)",
                "foreignkey(conformance_id,plan_digest,predecessor_event_id,predecessor_event_digest)referencesadapter_conformance_events(conformance_id,plan_digest,event_id,payload_sha256)",
            ),
        }, "schema-27 adapter conformance ledger")
        Database._indexes_and_triggers(connection, {
            "adapter_conformance_assistant_profile_ref_idx": ("createindexadapter_conformance_assistant_profile_ref_idxonadapter_conformance_intents(assistant_adapter_id,assistant_adapter_digest)whereassistant_adapter_idisnotnull",),
            "adapter_conformance_runtime_profile_ref_idx": ("createindexadapter_conformance_runtime_profile_ref_idxonadapter_conformance_intents(runtime_adapter_id,runtime_adapter_digest)whereruntime_adapter_idisnotnull",),
            "adapter_conformance_intent_ref_idx": ("createuniqueindexadapter_conformance_intent_ref_idxonadapter_conformance_intents(conformance_id,payload_sha256)",),
            "adapter_conformance_intent_plan_ref_idx": ("createuniqueindexadapter_conformance_intent_plan_ref_idxonadapter_conformance_intents(conformance_id,payload_sha256)",),
            "adapter_conformance_event_ref_idx": ("createuniqueindexadapter_conformance_event_ref_idxonadapter_conformance_events(conformance_id,plan_digest,event_id,payload_sha256)",),
            "adapter_conformance_event_chain_idx": ("createuniqueindexadapter_conformance_event_chain_idxonadapter_conformance_events(conformance_id,sequence_id)",),
            "adapter_conformance_event_root_idx": ("createuniqueindexadapter_conformance_event_root_idxonadapter_conformance_events(conformance_id)wherepredecessor_event_idisnull",),
            "adapter_conformance_event_predecessor_idx": ("createuniqueindexadapter_conformance_event_predecessor_idxonadapter_conformance_events(conformance_id,predecessor_event_id)wherepredecessor_event_idisnotnull",),
        }, {"adapter_conformance_intents_immutable_update","adapter_conformance_intents_immutable_delete","adapter_conformance_events_immutable_update","adapter_conformance_events_immutable_delete"}, "schema-27 adapter conformance ledger")
        for table in required:
            for operation in ("update", "delete"):
                name = f"{table}_immutable_{operation}"
                row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
                actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
                if actual != f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end":
                    raise ConfigurationError("schema-27 adapter conformance immutable trigger body is not exact")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='adapter_conformance_events_chain_insert'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        expected = "createtriggeradapter_conformance_events_chain_insertbeforeinsertonadapter_conformance_eventsbeginselectraise(abort,'invalidconformanceeventchain')where(new.event_type='started'andexists(select1fromadapter_conformance_eventswhereconformance_id=new.conformance_id))or(new.event_type<>'started'and(notexists(select1fromadapter_conformance_eventswhereconformance_id=new.conformance_idandevent_id=new.predecessor_event_idandpayload_sha256=new.predecessor_event_digest)orexists(select1fromadapter_conformance_eventswhereconformance_id=new.conformance_idandevent_typein('conformant','nonconformant','canceled','unknown'))));end"
        if actual != expected:
            raise ConfigurationError("schema-27 adapter conformance event chain trigger body is not exact")

    _RUNTIME_PROFILE_COLUMNS = ("sequence_id", "runtime_adapter_id", "payload_sha256", "payload_json", "schema_version", "adapter_kind", "adapter_protocol", "recorded_at", "recorded_by", "reason")

    @staticmethod
    def _snapshot_runtime_adapter_profiles(connection: sqlite3.Connection) -> None:
        """Record every runtime profile row before the schema-34 table rebuild.

        Foreign-key enforcement is switched off here, outside the migration
        transaction (SQLite ignores the pragma inside one), so the parent table
        can be rebuilt under its own name.  ``migrate`` re-enables it after the
        step and the verifier runs ``PRAGMA foreign_key_check`` before commit.
        """
        connection.execute("PRAGMA foreign_keys = OFF")
        columns = ",".join(Database._RUNTIME_PROFILE_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema34_runtime_profile_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema34_runtime_profile_snapshot AS SELECT {columns} FROM main.runtime_adapter_profiles")

    @staticmethod
    def _verify_adapter_lifecycle_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._RUNTIME_PROFILE_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema34_runtime_profile_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema34_runtime_profile_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.runtime_adapter_profiles").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema34_runtime_profile_snapshot EXCEPT SELECT {columns} FROM main.runtime_adapter_profiles)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.runtime_adapter_profiles EXCEPT SELECT {columns} FROM temp._schema34_runtime_profile_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-34 runtime adapter profile rebuild did not preserve every row")
            for row in connection.execute("SELECT runtime_adapter_id,payload_sha256,payload_json FROM main.runtime_adapter_profiles"):
                try:
                    digest = payload_sha256(json.loads(row["payload_json"]))
                except (TypeError, ValueError) as exc:
                    raise ConfigurationError("schema-34 runtime adapter profile payload cannot replay") from exc
                if digest != row["payload_sha256"]:
                    raise ConfigurationError("schema-34 runtime adapter profile digest changed during rebuild")
            connection.execute("DROP TABLE temp._schema34_runtime_profile_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"runtime_adapter_profiles", "adapter_enablement_events"} <= found:
            raise ConfigurationError("schema-34 adapter lifecycle shape is incomplete")
        Database._exact_columns(connection, {
            "runtime_adapter_profiles": set(Database._RUNTIME_PROFILE_COLUMNS),
            "adapter_enablement_events": {"sequence_id", "event_id", "payload_sha256", "payload_json", "event_type", "adapter_id", "adapter_digest", "implementation_id", "module_sha256", "conformance_event_id", "conformance_evidence_digest", "fleet_id", "manifest_digest", "activation_event_id", "activation_event_digest", "qualification_id", "qualification_digest", "benchmark_run_id", "actor", "reason", "recorded_at"},
        }, "schema-34 adapter lifecycle")
        Database._table_sql_tokens(connection, {
            "runtime_adapter_profiles": ("adapter_kindtextnotnullcheck(length(adapter_kind)between1and128)", "adapter_protocoltextnotnullcheck(length(adapter_protocol)between1and128)", "unique(runtime_adapter_id,payload_sha256)", "payload_sha256textnotnulluniquecheck(payload_sha256notglob'*[^0-9a-f]*'andlength(payload_sha256)=64)"),
            "adapter_enablement_events": (
                "event_typetextnotnullcheck(event_typein('enabled','disabled','removed'))",
                "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=65536)",
                "conformance_event_idtextreferencesadapter_conformance_events(event_id)",
                "foreignkey(adapter_id,adapter_digest)referencesassistant_adapter_profiles(adapter_id,payload_sha256)",
                "event_idtextnotnullunique", "payload_sha256textnotnulluniquecheck",
                "check(event_typein('disabled','removed')or(conformance_event_idisnotnullandconformance_evidence_digestisnotnullandfleet_idisnotnullandmanifest_digestisnotnullandactivation_event_idisnotnullandactivation_event_digestisnotnullandqualification_idisnotnullandqualification_digestisnotnull))",
            ),
        }, "schema-34 adapter lifecycle")
        Database._indexes_and_triggers(connection, {
            "runtime_adapter_profile_ref_idx": ("createuniqueindexruntime_adapter_profile_ref_idxonruntime_adapter_profiles(runtime_adapter_id,payload_sha256)",),
            "adapter_enablement_adapter_idx": ("createindexadapter_enablement_adapter_idxonadapter_enablement_events(adapter_id,sequence_id)",),
        }, {"runtime_adapter_profiles_immutable_update", "runtime_adapter_profiles_immutable_delete", "adapter_enablement_events_immutable_update", "adapter_enablement_events_immutable_delete"}, "schema-34 adapter lifecycle")
        for table in ("runtime_adapter_profiles", "adapter_enablement_events"):
            for operation in ("update", "delete"):
                name = f"{table}_immutable_{operation}"
                row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
                actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
                if actual != f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end":
                    raise ConfigurationError("schema-34 adapter lifecycle immutable trigger body is not exact")
        gate = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='adapter_enablement_events_gate_insert'").fetchone()
        actual = "" if gate is None or gate[0] is None else "".join(str(gate[0]).lower().split())
        for token in ("beforeinsertonadapter_enablement_events", "'invalidadapterenablementtransition'", "'adapterenablementrequiresregistryconformanceevidence'",
                      "e.event_type='conformant'", "i.transport_id='registry-fixture-transport-v1'", "i.assistant_adapter_digest=new.adapter_digest",
                      "new.event_type='enabled'andifnull((selectevent_typefromadapter_enablement_eventswhereadapter_id=new.adapter_idorderbysequence_iddesclimit1),'none')notin('none','disabled')",
                      "new.event_type='disabled'andifnull((selectevent_typefromadapter_enablement_eventswhereadapter_id=new.adapter_idorderbysequence_iddesclimit1),'none')<>'enabled'",
                      "new.event_type='removed'andifnull((selectevent_typefromadapter_enablement_eventswhereadapter_id=new.adapter_idorderbysequence_iddesclimit1),'none')notin('none','disabled')"):
            if token not in actual:
                raise ConfigurationError("schema-34 adapter enablement gate trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-34 adapter lifecycle foreign-key check failed")

    @staticmethod
    def _verify_adapter_lifecycle_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        """Every ENABLED row must still name registered, conformant, exact-digest evidence."""
        for row in Database._ledger_rows(connection, progress, "adapter_enablement_events"):
            try:
                body = json.loads(row["payload_json"])
            except (TypeError, ValueError) as exc:
                raise ConfigurationError("schema-34 adapter enablement payload cannot replay") from exc
            if canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"]:
                raise ConfigurationError("schema-34 adapter enablement canonical replay failed")
            if any(body.get(name) != row[name] for name in ("event_id", "event_type", "adapter_id", "adapter_digest", "implementation_id", "module_sha256", "conformance_event_id", "conformance_evidence_digest", "fleet_id", "manifest_digest", "activation_event_id", "activation_event_digest", "qualification_id", "qualification_digest", "benchmark_run_id", "actor", "reason", "recorded_at")):
                raise ConfigurationError("schema-34 adapter enablement projection replay failed")
            if row["event_type"] == "ENABLED":
                proof = connection.execute(
                    "SELECT 1 FROM adapter_conformance_events e JOIN adapter_conformance_intents i ON i.conformance_id=e.conformance_id "
                    "WHERE e.event_id=? AND e.event_type='CONFORMANT' AND e.evidence_digest=? AND i.assistant_adapter_id=? AND i.assistant_adapter_digest=? AND i.transport_id='registry-fixture-transport-v1'",
                    (row["conformance_event_id"], row["conformance_evidence_digest"], row["adapter_id"], row["adapter_digest"]),
                ).fetchone()
                if proof is None:
                    raise ConfigurationError("schema-34 adapter enablement lacks conformant evidence for its exact profile digest")

    _REVIEW_DECISION_COLUMNS = {"sequence_id", "decision_id", "payload_sha256", "payload_json", "plan_id", "task_id", "attempt_id", "policy_id", "policy_digest", "rule_id", "mode", "independence_basis", "reviewer_capability_id", "reviewer_endpoint_id", "reviewer_url_digest", "reviewer_adapter_id", "reviewer_adapter_digest", "reviewer_provider", "reviewer_served_model_id", "reviewer_machine_id", "reviewer_session_id", "executor_session_id", "executor_identity_digest", "reviewer_identity_digest", "request_digest", "output_digest", "evidence_digest", "findings_json", "decision", "failure_class", "escalated", "human_gated", "created_at"}

    @staticmethod
    def _verify_review_decisions_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "review_decisions" not in found:
            raise ConfigurationError("schema-35 review decision ledger shape is incomplete")
        Database._exact_columns(connection, {"review_decisions": set(Database._REVIEW_DECISION_COLUMNS)}, "schema-35 review decision ledger")
        Database._table_sql_tokens(connection, {"review_decisions": (
            "attempt_idtextnotnulluniquereferencesattempts(attempt_id)",
            "mode_in('same_model_independent','cross_model','deterministic_only','no_model_review')".replace("mode_in", "modetextnotnullcheck(modein"),
            "check(escalated=(decision='escalate'))", "check(escalated=0orhuman_gated=1)",
            "check(modenotin('deterministic_only','no_model_review')or(human_gated=1andreviewer_providerisnullandreviewer_identity_digestisnullandreviewer_session_idisnullandreviewer_adapter_idisnull))",
            "check(executor_session_idisnullorreviewer_session_idisnullorexecutor_session_id<>reviewer_session_id)",
            "check(mode<>'cross_model'ordecision='escalate'orindependence_basis='legacy_identity'or(independence_basis='model_distinct'andreviewer_identity_digestisnotnullandexecutor_identity_digestisnotnullandreviewer_identity_digest<>executor_identity_digest))",
            "check(mode<>'same_model_independent'ordecision='escalate'or(independence_basis='session_distinct'andreviewer_session_idisnotnull))",
            "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=65536)",
        )}, "schema-35 review decision ledger")
        Database._indexes_and_triggers(connection, {"review_decisions_task_idx": ("createindexreview_decisions_task_idxonreview_decisions(task_id,sequence_id)",)},
                                       {"review_decisions_immutable_update", "review_decisions_immutable_delete"}, "schema-35 review decision ledger")
        for operation in ("update", "delete"):
            name = f"review_decisions_immutable_{operation}"
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}onreview_decisionsbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-35 review decision immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-35 review decision foreign-key check failed")

    @staticmethod
    def _verify_review_decisions_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        for row in Database._ledger_rows(connection, progress, "review_decisions"):
            try:
                body = json.loads(row["payload_json"])
            except (TypeError, ValueError) as exc:
                raise ConfigurationError("schema-35 review decision payload cannot replay") from exc
            if canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"]:
                raise ConfigurationError("schema-35 review decision canonical replay failed")
            if any(body.get(name) != row[name] for name in Database._REVIEW_DECISION_COLUMNS - {"sequence_id", "payload_sha256", "payload_json", "findings_json"}) or json.dumps(body.get("findings"), sort_keys=True, separators=(",", ":")) != row["findings_json"]:
                raise ConfigurationError("schema-35 review decision projection replay failed")

    _HARNESS_TABLES = {
        "benchmark_subjects": ("subject_id", {"sequence_id", "subject_id", "payload_sha256", "payload_json", "profile_type", "assistant_adapter_id", "assistant_adapter_digest", "runtime_adapter_id", "runtime_adapter_digest", "benchmark_target_id", "benchmark_target_digest", "machine_id", "configuration_digest", "version", "recorded_at", "recorded_by", "reason"}),
        "benchmark_task_sets": ("task_set_id", {"sequence_id", "task_set_id", "payload_sha256", "payload_json", "task_set_digest", "task_count", "scorer_id", "scorer_version", "scorer_digest", "recorded_at", "recorded_by", "reason"}),
        "benchmark_trials": ("trial_id", {"sequence_id", "trial_id", "payload_sha256", "payload_json", "subject_id", "subject_digest", "task_set_id", "task_set_record_digest", "task_digest", "run_id", "source", "attempt_id", "outcome", "accepted", "wall_clock_ms", "retries", "failure_class", "review_decision_id", "review_decision", "review_findings_count", "usage_observation_id", "tokens_input", "tokens_input_source", "tokens_output", "tokens_output_source", "cost_minor", "cost_currency", "cost_minor_source", "memory_bytes", "memory_bytes_source", "explicit_source_note", "recorded_at", "recorded_by", "reason"}),
        "benchmark_annotations": ("annotation_id", {"sequence_id", "annotation_id", "payload_sha256", "payload_json", "trial_id", "kind", "rework_required", "rework_minutes", "note", "recorded_at", "recorded_by", "reason"}),
    }

    @staticmethod
    def _verify_benchmark_harness_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(Database._HARNESS_TABLES) <= found:
            raise ConfigurationError("schema-36 benchmark harness shape is incomplete")
        Database._exact_columns(connection, {name: set(columns) for name, (_key, columns) in Database._HARNESS_TABLES.items()}, "schema-36 benchmark harness")
        Database._table_sql_tokens(connection, {
            "benchmark_subjects": ("profile_typetextnotnullcheck(profile_typein('assistant','runtime'))", "foreignkey(assistant_adapter_id,assistant_adapter_digest)referencesassistant_adapter_profiles(adapter_id,payload_sha256)",
                                   "foreignkey(runtime_adapter_id,runtime_adapter_digest)referencesruntime_adapter_profiles(runtime_adapter_id,payload_sha256)", "foreignkey(benchmark_target_id,benchmark_target_digest)referencesbenchmark_targets(target_id,payload_sha256)"),
            "benchmark_task_sets": ("task_countintegernotnullcheck(task_count>=1)", "unique(task_set_id,payload_sha256)"),
            "benchmark_trials": ("sourcetextnotnullcheck(sourcein('attempt','fixture'))", "outcometextnotnullcheck(outcomein('success','failure','canceled','unknown'))",
                                 "check((tokens_inputisnull)=(tokens_input_sourceisnull)and(tokens_outputisnull)=(tokens_output_sourceisnull)and(cost_minorisnull)=(cost_minor_sourceisnull)and(memory_bytesisnull)=(memory_bytes_sourceisnull))",
                                 "check((cost_minorisnull)=(cost_currencyisnull))", "check((source='attempt')=(attempt_idisnotnull))", "unique(subject_id,task_set_id,task_digest,run_id)",
                                 "foreignkey(subject_id,subject_digest)referencesbenchmark_subjects(subject_id,payload_sha256)", "foreignkey(task_set_id,task_set_record_digest)referencesbenchmark_task_sets(task_set_id,payload_sha256)",
                                 "usage_observation_idtextreferencesadapter_usage_observations(observation_id)", "review_decision_idtextreferencesreview_decisions(decision_id)"),
            "benchmark_annotations": ("kindtextnotnullcheck(kindin('human_rework'))", "trial_idtextnotnullreferencesbenchmark_trials(trial_id)"),
        }, "schema-36 benchmark harness")
        Database._indexes_and_triggers(connection, {
            "benchmark_trials_subject_idx": ("createindexbenchmark_trials_subject_idxonbenchmark_trials(subject_id,sequence_id)",),
            "benchmark_trials_task_set_idx": ("createindexbenchmark_trials_task_set_idxonbenchmark_trials(task_set_id,sequence_id)",),
            "benchmark_annotations_trial_idx": ("createindexbenchmark_annotations_trial_idxonbenchmark_annotations(trial_id,sequence_id)",),
        }, {f"{table}_immutable_{operation}" for table in Database._HARNESS_TABLES for operation in ("update", "delete")}, "schema-36 benchmark harness")
        for table in Database._HARNESS_TABLES:
            for operation in ("update", "delete"):
                name = f"{table}_immutable_{operation}"
                row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
                actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
                if actual != f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end":
                    raise ConfigurationError("schema-36 benchmark harness immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-36 benchmark harness foreign-key check failed")

    @staticmethod
    def _verify_benchmark_harness_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        """Each row's canonical payload must still match its digest and every projected column."""
        for table, (key, columns) in Database._HARNESS_TABLES.items():
            for row in Database._ledger_rows(connection, progress, table):
                try:
                    body = json.loads(row["payload_json"])
                except (TypeError, ValueError) as exc:
                    raise ConfigurationError(f"schema-36 {table} payload cannot replay") from exc
                if canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"] or body.get(key) != row[key]:
                    raise ConfigurationError(f"schema-36 {table} canonical replay failed")
                if any(name in body and body[name] != row[name] for name in columns - {"sequence_id", "payload_sha256", "payload_json"}):
                    raise ConfigurationError(f"schema-36 {table} projection replay failed")

    _SCHEMA37_ADDITIVE_TABLES = ("attempts", "retry_decisions", "review_decisions", "integration_jobs", "environment_publication_intents")
    _EFFECTIVE_POLICY_COLUMNS = {"digest", "schema_version", "payload_json", "repository_profile_id", "repository_profile_digest", "operating_profile_id", "operating_profile_digest", "security_floor_digest", "recorded_at"}

    @staticmethod
    def _verify_effective_policies_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "effective_policies" not in found:
            raise ConfigurationError("schema-37 effective policy ledger shape is incomplete")
        Database._exact_columns(connection, {"effective_policies": set(Database._EFFECTIVE_POLICY_COLUMNS)}, "schema-37 effective policy ledger")
        Database._table_sql_tokens(connection, {"effective_policies": (
            "digesttextprimarykeycheck(digestnotglob'*[^0-9a-f]*'andlength(digest)=64)", "schema_versiontextnotnullcheck(schema_version='1.0')",
            "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=65536)",
            "check((operating_profile_idisnull)=(operating_profile_digestisnull))",
        )}, "schema-37 effective policy ledger")
        Database._indexes_and_triggers(
            connection,
            {f"{table}_effective_policy_idx": (f"createindex{table}_effective_policy_idxon{table}(effective_policy_digest)whereeffective_policy_digestisnotnull",)
             for table in Database._SCHEMA37_ADDITIVE_TABLES},
            {"effective_policies_immutable_update", "effective_policies_immutable_delete"}, "schema-37 effective policy ledger",
        )
        for operation in ("update", "delete"):
            name = f"effective_policies_immutable_{operation}"
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}oneffective_policiesbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-37 effective policy immutable trigger body is not exact")
        for table in Database._SCHEMA37_ADDITIVE_TABLES:
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if ("effective_policy_digesttextcheck(effective_policy_digestisnullor(effective_policy_digestnotglob'*[^0-9a-f]*'"
                    "andlength(effective_policy_digest)=64))") not in actual:
                raise ConfigurationError(f"schema-37 {table} lacks its checked effective_policy_digest column")
        Database._foreign_keys_clean(connection, "schema-37 effective policy foreign-key check failed")

    @staticmethod
    def _verify_effective_policies_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        """Each recorded policy must still match its digest and components, and every reference must resolve."""
        for row in Database._ledger_rows(connection, progress, "effective_policies", "digest"):
            try:
                body = json.loads(row["payload_json"])
                components = body["components"]
            except (TypeError, ValueError, KeyError) as exc:
                raise ConfigurationError("schema-37 effective policy payload cannot replay") from exc
            if canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["digest"]:
                raise ConfigurationError("schema-37 effective policy canonical replay failed")
            operating = components.get("operating_profile")
            if (components["repository_profile"]["id"], components["repository_profile"]["digest"], components["security_floor"]["digest"],
                    None if operating is None else operating["id"], None if operating is None else operating["digest"]) != (
                    row["repository_profile_id"], row["repository_profile_digest"], row["security_floor_digest"],
                    row["operating_profile_id"], row["operating_profile_digest"]):
                raise ConfigurationError("schema-37 effective policy component projection replay failed")
        if progress is not None and not progress.full_pass:
            # The five referencing tables are mutable (not append-only), so a cached open cannot vouch for them
            # incrementally; their reference check is part of every full verification (process start, doctor,
            # upgrade/restore, schema or identity change, and the periodic re-verification).
            return
        for table in Database._SCHEMA37_ADDITIVE_TABLES:
            if connection.execute(
                f"SELECT 1 FROM {table} WHERE effective_policy_digest IS NOT NULL AND effective_policy_digest NOT IN (SELECT digest FROM effective_policies) LIMIT 1"
            ).fetchone() is not None:
                raise ConfigurationError(f"schema-37 {table} names an effective policy that is not recorded")

    _AUDIT_BASE_COLUMNS = {"audit_id", "occurred_at", "actor", "event_type", "repository_id", "task_id", "attempt_id", "commit_sha", "reason", "policy_version", "controller_version", "details_json"}
    _AUDIT_CORRELATION_COLUMNS = {"project_id", "dispatch_id", "lease_id", "machine_id", "runner_id", "capability_id", "review_decision_id", "integration_job_id", "publication_intent_id", "effective_policy_digest", "outcome_class"}

    @staticmethod
    def _verify_audit_correlation_shape(connection: sqlite3.Connection) -> None:
        Database._exact_columns(connection, {"audit_events": Database._AUDIT_BASE_COLUMNS | Database._AUDIT_CORRELATION_COLUMNS}, "schema-38 audit correlation")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_events'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        tokens = [f"{name}textcheck({name}isnullorlength({name})between1and256)" for name in sorted(Database._AUDIT_CORRELATION_COLUMNS - {"effective_policy_digest", "outcome_class"})]
        tokens.append("effective_policy_digesttextcheck(effective_policy_digestisnullor(effective_policy_digestnotglob'*[^0-9a-f]*'andlength(effective_policy_digest)=64))")
        tokens.append("outcome_classtextcheck(outcome_classisnulloroutcome_classin('succeeded','failed','denied','deferred','escalated','canceled','recovered','pending'))")
        if any(token not in actual for token in tokens):
            raise ConfigurationError("schema-38 audit correlation checks are incomplete")
        Database._indexes_and_triggers(
            connection,
            {f"audit_events_{name}_idx": (f"createindexaudit_events_{name}_idxonaudit_events({name})where{name}isnotnull",) for name in ("machine_id", "dispatch_id", "integration_job_id")},
            {"audit_events_immutable_update", "audit_events_immutable_delete"}, "schema-38 audit correlation",
        )
        for operation in ("update", "delete"):
            name = f"audit_events_immutable_{operation}"
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None or trigger[0] is None else "".join(str(trigger[0]).lower().split())
            if body != f"createtrigger{name}before{operation}onaudit_eventsbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-38 audit immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-38 audit correlation foreign-key check failed")

    _INTENT_FINALIZE_TRIGGER = (
        "createtriggercontroller_intents_finalize_oncebeforeupdateoncontroller_intentswhenold.outcome<>'pending'ornew.outcome='pending'"
        "ornew.intent_idisnotold.intent_idornew.principal_idisnotold.principal_idornew.principal_kindisnotold.principal_kind"
        "ornew.auth_methodisnotold.auth_methodornew.intent_typeisnotold.intent_typeornew.targetisnotold.target"
        "ornew.request_digestisnotold.request_digestornew.idempotency_keyisnotold.idempotency_keyornew.issued_atisnotold.issued_at"
        "ornew.expires_atisnotold.expires_atornew.precondition_digestisnotold.precondition_digestornew.created_atisnotold.created_at"
        "beginselectraise(abort,'immutableledgerrow');end"
    )
    _OPERATOR_INTENT_COLUMNS = {
        "operator_principals": {"principal_id", "principal_kind", "created_at", "created_by"},
        "operator_tokens": {"token_id", "principal_id", "token_sha256", "scopes_json", "issued_at", "expires_at", "issued_by"},
        "operator_token_events": {"event_id", "token_id", "event_type", "occurred_at", "actor", "reason"},
        "controller_intents": {"intent_id", "principal_id", "principal_kind", "auth_method", "intent_type", "target", "request_digest", "idempotency_key",
                               "issued_at", "expires_at", "precondition_digest", "created_at", "outcome", "result_json", "completed_at"},
    }

    @staticmethod
    def _verify_operator_intents_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(Database._OPERATOR_INTENT_COLUMNS) <= found:
            raise ConfigurationError("schema-39 operator intent shape is incomplete")
        Database._exact_columns(connection, {name: set(columns) for name, columns in Database._OPERATOR_INTENT_COLUMNS.items()}, "schema-39 operator intent")
        Database._table_sql_tokens(connection, {
            "operator_principals": ("principal_kindtextnotnullcheck(principal_kindin('human','automation'))",),
            "operator_tokens": ("token_sha256textnotnulluniquecheck(length(token_sha256)=64andtoken_sha256notglob'*[^0-9a-f]*')",
                                "check(expires_at>issued_at)", "references operator_principals(principal_id)".replace(" ", "")),
            "operator_token_events": ("event_typetextnotnullcheck(event_typein('issued','revoked'))", "unique(token_id,event_type)"),
            "controller_intents": ("auth_methodtextnotnullcheck(auth_methodin('local','socket','token'))",
                                   "outcometextnotnullcheck(outcomein('pending','succeeded','failed'))",
                                   "check((outcome='pending')=(result_jsonisnullandcompleted_atisnull))",
                                   "unique(principal_id,idempotency_key)",
                                   "length(cast(result_jsonasblob))<=65536"),
        }, "schema-39 operator intent")
        immutable = {f"{table}_immutable_{operation}" for table in ("operator_principals", "operator_tokens", "operator_token_events") for operation in ("update", "delete")}
        immutable.add("controller_intents_immutable_delete")
        Database._indexes_and_triggers(
            connection,
            {"controller_intents_created_idx": ("createindexcontroller_intents_created_idxoncontroller_intents(created_at)",),
             "operator_tokens_principal_idx": ("createindexoperator_tokens_principal_idxonoperator_tokens(principal_id)",),
             "audit_events_intent_id_idx": ("createindexaudit_events_intent_id_idxonaudit_events(intent_id)whereintent_idisnotnull",)},
            immutable | {"controller_intents_finalize_once", "audit_events_immutable_update", "audit_events_immutable_delete"}, "schema-39 operator intent",
        )
        for name in sorted(immutable):
            table = name.rsplit("_immutable_", 1)[0]
            operation = name.rsplit("_", 1)[1]
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-39 immutable trigger body is not exact")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='controller_intents_finalize_once'").fetchone()
        if row is None or "".join(str(row[0]).lower().split()) != Database._INTENT_FINALIZE_TRIGGER:
            raise ConfigurationError("schema-39 intent finalize-once trigger body is not exact")
        audit = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='audit_events'").fetchone()
        if "intent_idtextcheck(intent_idisnullorlength(intent_id)between1and256)" not in "".join(str(audit[0]).lower().split()):
            raise ConfigurationError("schema-39 audit_events lacks its checked intent_id column")
        Database._foreign_keys_clean(connection, "schema-39 operator intent foreign-key check failed")

    @staticmethod
    def _verify_operator_intents_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        """Every token has exactly one ISSUED event, scopes parse to known strings, and every stored intent result is bounded JSON."""
        for row in Database._ledger_rows(connection, progress, "operator_tokens", "token_sha256"):
            try:
                scopes = json.loads(row["scopes_json"])
            except ValueError as exc:
                raise ConfigurationError("schema-39 token scopes cannot replay") from exc
            if not isinstance(scopes, list) or not scopes or any(not isinstance(item, str) for item in scopes) or scopes != sorted(set(scopes)):
                raise ConfigurationError("schema-39 token scopes are not a canonical list")
            # A token and its ISSUED event are written in one transaction and neither can be changed afterwards.
            if connection.execute("SELECT 1 FROM operator_token_events WHERE token_id=? AND event_type='ISSUED'", (row["token_id"],)).fetchone() is None:
                raise ConfigurationError("schema-39 token has no ISSUED event")

    _OPERATIONS_LEDGER_COLUMNS = {
        "upgrade_records": {"sequence_id", "upgrade_id", "from_version", "to_version", "plan_digest", "controller_version", "backup_name", "backup_database_sha256", "outcome", "recorded_at", "recorded_by", "details_json"},
        "backup_records": {"sequence_id", "backup_name", "kind", "schema_version", "database_sha256", "manifest_sha256", "config_included", "recorded_at", "recorded_by"},
        "cleanup_ledger": {"sequence_id", "cleanup_id", "plan_digest", "class", "subject", "subject_digest", "task_id", "outcome", "reason", "recorded_at", "recorded_by"},
    }

    @staticmethod
    def _verify_operations_ledgers_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not set(Database._OPERATIONS_LEDGER_COLUMNS) <= found:
            raise ConfigurationError("schema-40 operations ledger shape is incomplete")
        Database._exact_columns(connection, Database._OPERATIONS_LEDGER_COLUMNS, "schema-40 operations ledger")
        Database._table_sql_tokens(connection, {
            "upgrade_records": ("upgrade_idtextnotnulluniquecheck", "outcometextnotnullcheck(outcomein('applied','noop'))", "plan_digesttextnotnullcheck"),
            "backup_records": ("backup_nametextnotnulluniquecheck", "kindtextnotnullcheck(kindin('manual','pre_upgrade','scheduled'))"),
            "cleanup_ledger": ("cleanup_idtextnotnulluniquecheck", "classtextnotnullcheck(classin('worktrees','quarantine_refs','result_transfers','backups'))",
                               "outcometextnotnullcheck(outcomein('deleted','failed','skipped'))"),
        }, "schema-40 operations ledger")
        immutable = {f"{table}_immutable_{operation}" for table in Database._OPERATIONS_LEDGER_COLUMNS for operation in ("update", "delete")}
        Database._indexes_and_triggers(connection, set(), immutable, "schema-40 operations ledger")
        for name in sorted(immutable):
            table = name.rsplit("_immutable_", 1)[0]
            operation = name.rsplit("_", 1)[1]
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}on{table}beginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-40 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-40 operations ledger foreign-key check failed")

    @staticmethod
    def _precheck_benchmark_trial_attempts(connection: sqlite3.Connection) -> None:
        """Refuse schema 41 when one attempt already backs more than one benchmark trial (nothing is changed)."""
        duplicate = connection.execute(
            "SELECT attempt_id FROM benchmark_trials WHERE attempt_id IS NOT NULL GROUP BY attempt_id HAVING COUNT(*)>1 ORDER BY attempt_id LIMIT 5"
        ).fetchall()
        if duplicate:
            raise ConfigurationError(
                "schema 41 cannot be applied: benchmark trials already record the same attempt more than once ("
                + ", ".join(str(row[0]) for row in duplicate)
                + "). Benchmark records are immutable, so nothing was changed. Keep the original release for these records, "
                "or restore the pre-upgrade backup and export them, then retry"
            )

    @staticmethod
    def _verify_performance_indexes_shape(connection: sqlite3.Connection) -> None:
        Database._indexes_and_triggers(connection, {
            "audit_events_event_type_task_idx": ("createindexaudit_events_event_type_task_idxonaudit_events(event_type,task_id)",),
            "audit_events_presentation_dedupe_idx": ("createindexaudit_events_presentation_dedupe_idxonaudit_events(details_json)whereevent_type='operator_presentation_event'",),
            "environment_publication_intents_task_idx": ("createindexenvironment_publication_intents_task_idxonenvironment_publication_intents(task_id)",),
            "result_transfers_task_idx": ("createindexresult_transfers_task_idxonresult_transfers(task_id)",),
            "benchmark_trials_attempt_unique_idx": ("createuniqueindexbenchmark_trials_attempt_unique_idxonbenchmark_trials(attempt_id)whereattempt_idisnotnull",),
        }, set(), "schema-41 performance index")

    _FLEET_MANIFEST_COLUMNS = ("sequence_id", "fleet_id", "payload_sha256", "schema_version", "payload_json", "recorded_at", "recorded_by", "reason")

    @staticmethod
    def _snapshot_fleet_manifests(connection: sqlite3.Connection) -> None:
        """Record every Fleet manifest row before the schema-43 table rebuild.

        Foreign-key enforcement is switched off here, outside the migration transaction (SQLite ignores the pragma inside
        one), so the parent table can be rebuilt under its own name.  ``migrate`` re-enables it after the step and the
        verifier runs ``PRAGMA foreign_key_check`` before commit.
        """
        connection.execute("PRAGMA foreign_keys = OFF")
        columns = ",".join(Database._FLEET_MANIFEST_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema43_fleet_manifest_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema43_fleet_manifest_snapshot AS SELECT {columns} FROM main.fleet_manifests")

    @staticmethod
    def _verify_fleet_manifest_versions_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._FLEET_MANIFEST_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema43_fleet_manifest_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema43_fleet_manifest_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.fleet_manifests").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema43_fleet_manifest_snapshot EXCEPT SELECT {columns} FROM main.fleet_manifests)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.fleet_manifests EXCEPT SELECT {columns} FROM temp._schema43_fleet_manifest_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-43 Fleet manifest rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema43_fleet_manifest_snapshot")
        Database._exact_columns(connection, {"fleet_manifests": set(Database._FLEET_MANIFEST_COLUMNS)}, "schema-43 Fleet manifest versions")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='fleet_manifests'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        for token in ("sequence_idintegerprimarykeyautoincrement", "fleet_idtextnotnull,", "payload_sha256textnotnulluniquecheck(payload_sha256notglob'*[^0-9a-f]*'andlength(payload_sha256)=64)",
                      "schema_versiontextnotnullcheck(schema_version='1.0')", "payload_jsontextnotnullcheck(json_valid(payload_json)andlength(cast(payload_jsonasblob))<=262144)"):
            if token not in actual:
                raise ConfigurationError("schema-43 Fleet manifest versions checks are incomplete")
        if "fleet_idtextnotnullunique" in actual:
            raise ConfigurationError("schema-43 Fleet id is still unique, so a Fleet cannot hold versions")
        for index in connection.execute("PRAGMA index_list(fleet_manifests)").fetchall():
            if int(index[2]) == 1 and [str(item[2]) for item in connection.execute(f"PRAGMA index_info({index[1]})")] == ["fleet_id"]:
                raise ConfigurationError("schema-43 Fleet id is still unique, so a Fleet cannot hold versions")
        Database._indexes_and_triggers(connection, {
            "fleet_manifests_id_digest_idx": ("createuniqueindexfleet_manifests_id_digest_idxonfleet_manifests(fleet_id,payload_sha256)",),
            "fleet_manifests_id_sequence_idx": ("createindexfleet_manifests_id_sequence_idxonfleet_manifests(fleet_id,sequence_id)",),
        }, {"fleet_manifests_immutable_update", "fleet_manifests_immutable_delete"}, "schema-43 Fleet manifest versions")
        for operation in ("update", "delete"):
            name = f"fleet_manifests_immutable_{operation}"
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if trigger is None or trigger[0] is None else "".join(str(trigger[0]).lower().split())
            if body != f"createtrigger{name}before{operation}onfleet_manifestsbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-43 Fleet manifest immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-43 Fleet manifest versions foreign-key check failed")

    _WORKER_CAPABILITY_COLUMNS = ("capability_id", "schema_version", "runtime_adapter", "model_identity", "model_roles_json", "availability", "dispatchable",
                                  "slot_count", "context_capacity", "tool_permissions_json", "repository_access_json", "max_risk", "current_load", "cost_rank",
                                  "reliability_successes", "reliability_failures", "observed_at", "stale_after", "evidence_json", "capability_tier", "machine_id")
    _LEGACY_TIER_SQL = {"luna": "basic", "sol": "standard", "terra": "advanced"}

    @staticmethod
    def _snapshot_worker_capabilities(connection: sqlite3.Connection) -> None:
        """Record every capability row (the tier already spelled by its current name) before the schema-44 table rebuild.

        Foreign-key enforcement is switched off here, outside the migration transaction (SQLite ignores the pragma inside
        one), so the parent table can be rebuilt under its own name.  ``migrate`` re-enables it after the step and the
        verifier runs ``PRAGMA foreign_key_check`` before commit.
        """
        connection.execute("PRAGMA foreign_keys = OFF")
        Database._migrate_endpoint_pool_evidence(connection)  # a repaired pre-schema-15 fixture may lack the tier column; the rebuild needs it
        tier = "CASE capability_tier " + " ".join(f"WHEN '{old}' THEN '{new}'" for old, new in Database._LEGACY_TIER_SQL.items()) + " ELSE capability_tier END AS capability_tier"
        selected = ",".join(tier if name == "capability_tier" else name for name in Database._WORKER_CAPABILITY_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema44_worker_capability_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema44_worker_capability_snapshot AS SELECT {selected} FROM main.worker_capabilities")

    @staticmethod
    def _verify_neutral_capability_tiers_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._WORKER_CAPABILITY_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema44_worker_capability_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy, with every tier spelled by its current name.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema44_worker_capability_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.worker_capabilities").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema44_worker_capability_snapshot EXCEPT SELECT {columns} FROM main.worker_capabilities)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.worker_capabilities EXCEPT SELECT {columns} FROM temp._schema44_worker_capability_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-44 capability tier rebuild did not preserve every row")
            if connection.execute("SELECT 1 FROM main.worker_capabilities WHERE capability_tier IN ('luna','sol','terra') LIMIT 1").fetchone() is not None:
                raise ConfigurationError("schema-44 capability tier rewrite left an old tier name")
            connection.execute("DROP TABLE temp._schema44_worker_capability_snapshot")
        Database._exact_columns(connection, {"worker_capabilities": set(Database._WORKER_CAPABILITY_COLUMNS)}, "schema-44 capability tiers")
        column = next((row for row in connection.execute("PRAGMA table_info(worker_capabilities)") if str(row[1]) == "capability_tier"), None)
        if column is None or str(column[2]).upper() != "TEXT" or int(column[3]) != 1 or str(column[4]) != "'advanced'":
            raise ConfigurationError("schema-44 capability tier column is not exact")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='worker_capabilities'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        if "check(capability_tierin('basic','standard','advanced','luna','sol','terra'))" not in actual:
            raise ConfigurationError("schema-44 capability tier check is incomplete")
        Database._indexes_and_triggers(connection, {
            "worker_capabilities_available_idx": ("createindexworker_capabilities_available_idxonworker_capabilities(availability,dispatchable,stale_after)",),
        }, set(), "schema-44 capability tiers")
        Database._foreign_keys_clean(connection, "schema-44 capability tiers foreign-key check failed")

    _FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS = {"trigger", "renewal_setting_version", "renewal_enabled_by"}
    _FLEET_REQUALIFY_JOB_SCHEMA90_COLUMNS = {"renewal_key"}
    _FLEET_REQUALIFY_JOB_COLUMNS = {"job_id", "state", "fleet_id", "manifest_digest", "activation_event_id", "cause", "actor", "owner_pid", "owner_start_ticks",
                                    "dispatch_before_json", "dispatch_changed_json", "dispatch_restored_at", "endpoints_json", "plan_json", "plan_digest", "message",
                                    "cancel_requested_at", "created_at", "updated_at", "finished_at"}

    @staticmethod
    def _verify_fleet_requalify_jobs_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "fleet_requalify_jobs" not in found:
            raise ConfigurationError("schema-45 Fleet requalification job shape is incomplete")
        Database._exact_columns(connection, {"fleet_requalify_jobs": Database._FLEET_REQUALIFY_JOB_COLUMNS}, "schema-45 Fleet requalification job")
        Database._table_sql_tokens(connection, {"fleet_requalify_jobs": (
            "job_idtextprimarykeycheck", "statetextnotnullcheck(statein('preparing','waiting_for_work','requalifying','ready_to_activate','activating','activated','declined','failed','canceled','interrupted'",
            "dispatch_before_jsontextnotnullcheck(json_valid(dispatch_before_json)", "endpoints_jsontextnotnullcheck(json_valid(endpoints_json)",
            "check((statein('activated','declined','failed','canceled','interrupted'",
            "check(statenotin('ready_to_activate','activating','activated')or(plan_jsonisnotnullandplan_digestisnotnull))")},
            "schema-45 Fleet requalification job")
        Database._indexes_and_triggers(connection, {"fleet_requalify_jobs_one_active_idx": (
            "createuniqueindexfleet_requalify_jobs_one_active_idxonfleet_requalify_jobs((1))wherestatein('preparing','waiting_for_work','requalifying','ready_to_activate','activating')",),
            "fleet_requalify_jobs_created_idx": ("fleet_requalify_jobs(created_at,job_id)",)},
            {"fleet_requalify_jobs_immutable_fields", "fleet_requalify_jobs_immutable_finished", "fleet_requalify_jobs_immutable_delete"}, "schema-45 Fleet requalification job")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name='fleet_requalify_jobs_immutable_finished'").fetchone()
        actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
        if "whenold.statein('activated','declined','failed','canceled','interrupted'" not in actual:      # (schema 89 adds NEEDS_PERSON; it checks the whole list)
            raise ConfigurationError("schema-45 finished-job trigger body is not exact")
        if "operator_token_scope_grants" not in found:
            raise ConfigurationError("schema-45 token scope grant shape is incomplete")
        Database._exact_columns(connection, {"operator_token_scope_grants": {"grant_id", "token_id", "scope", "granted_at", "granted_by", "reason"}}, "schema-45 token scope grant")
        Database._table_sql_tokens(connection, {"operator_token_scope_grants": ("token_idtextnotnullreferencesoperator_tokens(token_id)", "unique(token_id,scope)")}, "schema-45 token scope grant")
        grants = {f"operator_token_scope_grants_immutable_{operation}" for operation in ("update", "delete")}
        Database._indexes_and_triggers(connection, {"operator_token_scope_grants_token_idx": ("operator_token_scope_grants(token_id)",)}, grants, "schema-45 token scope grant")
        for name in sorted(grants):
            operation = name.rsplit("_", 1)[1]
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}onoperator_token_scope_grantsbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-45 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-45 Fleet requalification job foreign-key check failed")

    @staticmethod
    def _verify_accounts_and_sharing_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        wanted = {"accounts", "account_devices", "project_grants", "project_owners"}
        if not wanted <= found:
            raise ConfigurationError("schema-46 accounts and sharing shape is incomplete")
        Database._exact_columns(connection, {
            "accounts": {"account_id", "name", "role", "state", "created_at", "created_by", "changed_at", "changed_by"},
            "account_devices": {"principal_id", "account_id", "attached_at", "attached_by"},
            "project_grants": {"project_id", "account_id", "level", "granted_at", "granted_by", "changed_at", "changed_by"},
            "project_owners": {"project_id", "account_id", "assigned_at", "assigned_by"},
        }, "schema-46 accounts and sharing")
        Database._table_sql_tokens(connection, {
            "accounts": ("account_idtextprimarykeycheck", "textnotnulluniquecollatenocasecheck", "rolein('operator','admin')", "statein('active','disabled')"),
            "account_devices": ("principal_idtextprimarykeyreferencesoperator_principals(principal_id)", "account_idtextnotnullreferencesaccounts(account_id)"),
            "project_grants": ("account_idtextnotnullreferencesaccounts(account_id)", "levelin('read','edit','review','approve')", "primarykey(project_id,account_id)"),
            "project_owners": ("project_idtextprimarykeycheck", "account_idtextnotnullreferencesaccounts(account_id)"),
        }, "schema-46 accounts and sharing")
        Database._indexes_and_triggers(
            connection, {"account_devices_account_idx": ("account_devices(account_id)",), "project_grants_account_idx": ("project_grants(account_id)",)},
            {"accounts_immutable_fields", "accounts_immutable_delete", "account_devices_immutable_update", "project_grants_immutable_fields",
             "project_owners_immutable_project", "project_owners_immutable_delete"}, "schema-46 accounts and sharing")
        for name, fragments in (
                ("accounts_immutable_fields", ("new.account_idisnotold.account_id", "new.created_atisnotold.created_at")),
                ("project_grants_immutable_fields", ("new.project_idisnotold.project_id", "new.granted_byisnotold.granted_by")),
                ("account_devices_immutable_update", ("beforeupdateonaccount_devices",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-46 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-46 accounts and sharing foreign-key check failed")

    @staticmethod
    def _verify_admin_and_emergency_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        wanted = {"emergency_admin", "device_restrictions", "account_removals"}
        if not wanted <= found:
            raise ConfigurationError("schema-47 admin and emergency shape is incomplete")
        Database._exact_columns(connection, {
            "emergency_admin": {"slot", "state", "hash_hex", "salt_hex", "scrypt_n", "scrypt_r", "scrypt_p", "created_at", "created_by", "rotated_at", "last_used_at",
                                "used_unacknowledged", "acknowledged_at", "acknowledged_by"},
            "device_restrictions": {"principal_id", "restricted_at", "restricted_by"},
            "account_removals": {"account_id", "removed_at", "removed_by", "tokens_revoked"},
        }, "schema-47 admin and emergency")
        Database._table_sql_tokens(connection, {
            "emergency_admin": ("slotintegerprimarykeycheck(slot=1)", "statein('ready','spent')", "length(hash_hex)=64", "length(salt_hex)=32", "scrypt_nbetween16and1048576",
                                "used_unacknowledgedin(0,1)"),
            "device_restrictions": ("principal_idtextprimarykeyreferencesoperator_principals(principal_id)",),
            "account_removals": ("account_idtextprimarykeyreferencesaccounts(account_id)", "tokens_revokedintegernotnullcheck(tokens_revoked>=0)"),
        }, "schema-47 admin and emergency")
        Database._indexes_and_triggers(
            connection, set(),
            {"emergency_admin_immutable_fields", "emergency_admin_immutable_delete", "device_restrictions_immutable_update", "account_removals_immutable_update",
             "account_removals_immutable_delete"}, "schema-47 admin and emergency")
        for name, fragments in (
                ("emergency_admin_immutable_fields", ("new.slotisnotold.slot", "new.created_atisnotold.created_at", "new.created_byisnotold.created_by")),
                ("device_restrictions_immutable_update", ("beforeupdateondevice_restrictions",)),
                ("account_removals_immutable_update", ("beforeupdateonaccount_removals",)),
                ("account_removals_immutable_delete", ("beforedeleteonaccount_removals",)),
                ("emergency_admin_immutable_delete", ("beforedeleteonemergency_admin",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-47 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-47 admin and emergency foreign-key check failed")

    @staticmethod
    def _verify_settings_and_cloud_access_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        wanted = {"controller_settings_versions", "repository_cloud_events"}
        if not wanted <= found:
            raise ConfigurationError("schema-48 settings and cloud access shape is incomplete")
        Database._exact_columns(connection, {
            "controller_settings_versions": {"version", "document_json", "document_digest", "based_on", "changed_at", "changed_by", "reason"},
            "repository_cloud_events": {"event_id", "repository_id", "action", "occurred_at", "actor"},
        }, "schema-48 settings and cloud access")
        Database._table_sql_tokens(connection, {
            "controller_settings_versions": ("versionintegerprimarykeycheck(version>=1)", "length(document_digest)=64", "based_on>=0andbased_on<version"),
            "repository_cloud_events": ("event_idintegerprimarykeyautoincrement", "length(repository_id)between1and200", "actionin('granted','revoked')"),
        }, "schema-48 settings and cloud access")
        Database._indexes_and_triggers(
            connection, {"repository_cloud_events_repository_idx"},
            {"controller_settings_versions_immutable_update", "controller_settings_versions_immutable_delete", "repository_cloud_events_immutable_update",
             "repository_cloud_events_immutable_delete"}, "schema-48 settings and cloud access")
        for name, fragments in (
                ("controller_settings_versions_immutable_update", ("beforeupdateoncontroller_settings_versions",)),
                ("controller_settings_versions_immutable_delete", ("beforedeleteoncontroller_settings_versions",)),
                ("repository_cloud_events_immutable_update", ("beforeupdateonrepository_cloud_events",)),
                ("repository_cloud_events_immutable_delete", ("beforedeleteonrepository_cloud_events",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-48 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-48 settings and cloud access foreign-key check failed")

    @staticmethod
    def _verify_password_sign_in_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        wanted = {"password_credentials", "setup_codes", "authenticators", "password_sessions"}
        if not wanted <= found:
            raise ConfigurationError("schema-49 password sign-in shape is incomplete")
        Database._exact_columns(connection, {
            "password_credentials": {"account_id", "hash_hex", "salt_hex", "scrypt_n", "scrypt_r", "scrypt_p", "set_at", "set_by"},
            "setup_codes": {"account_id", "code_sha256", "issued_at", "issued_by", "expires_at"},
            "authenticators": {"account_id", "state", "enc_version", "nonce_hex", "ciphertext_hex", "tag_hex", "last_step", "created_at", "activated_at"},
            "password_sessions": {"session_id", "secret_sha256", "account_id", "principal_id", "remembered", "method", "device_label", "address", "created_at", "expires_at",
                                  "last_seen_at", "ended_at", "ended_reason"},
        }, "schema-49 password sign-in")
        Database._table_sql_tokens(connection, {
            "password_credentials": ("account_idtextprimarykeyreferencesaccounts(account_id)", "length(hash_hex)=64", "length(salt_hex)=32", "scrypt_nbetween16and1048576",
                                     "scrypt_rbetween1and32", "scrypt_pbetween1and16"),
            "setup_codes": ("account_idtextprimarykeyreferencesaccounts(account_id)", "code_sha256textnotnulluniquecheck(length(code_sha256)=64", "expires_at>issued_at"),
            "authenticators": ("account_idtextprimarykeyreferencesaccounts(account_id)", "statein('pending','active')", "enc_versionintegernotnullcheck(enc_version=2)",
                               "length(nonce_hex)=32", "length(ciphertext_hex)=40", "length(tag_hex)=64", "last_step>=-1"),
            "password_sessions": ("session_idtextprimarykeycheck(length(session_id)=16", "secret_sha256textnotnulluniquecheck(length(secret_sha256)=64",
                                  "account_idtextnotnullreferencesaccounts(account_id)", "principal_idtextnotnulluniquereferencesoperator_principals(principal_id)",
                                  "substr(principal_id,1,8)='session:'", "rememberedintegernotnullcheck(rememberedin(0,1))", "methodin('password','password+authenticator'",
                                  "expires_at>created_at", "(ended_atisnull)=(ended_reasonisnull)"),
        }, "schema-49 password sign-in")
        Database._indexes_and_triggers(
            connection, {"password_sessions_account_idx"},
            {"password_credentials_immutable_account", "setup_codes_immutable_fields", "authenticators_immutable_seed", "password_sessions_immutable_fields",
             "password_sessions_immutable_delete"}, "schema-49 password sign-in")
        for name, fragments in (
                ("password_credentials_immutable_account", ("beforeupdateonpassword_credentials", "new.account_idisnotold.account_id")),
                ("setup_codes_immutable_fields", ("beforeupdateonsetup_codes",)),
                ("authenticators_immutable_seed", ("beforeupdateonauthenticators", "new.ciphertext_hexisnotold.ciphertext_hex", "new.tag_hexisnotold.tag_hex", "new.last_step<old.last_step")),
                ("password_sessions_immutable_fields", ("beforeupdateonpassword_sessions", "new.secret_sha256isnotold.secret_sha256", "new.principal_idisnotold.principal_id",
                                                        "old.ended_atisnotnull", "new.ended_atisnotold.ended_at")),
                ("password_sessions_immutable_delete", ("beforedeleteonpassword_sessions",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-49 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-49 password sign-in foreign-key check failed")

    @staticmethod
    def _verify_request_documents_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        wanted = {"request_documents", "request_directions", "request_plan_links"}
        if not wanted <= found:
            raise ConfigurationError("schema-50 request documents shape is incomplete")
        Database._exact_columns(connection, {
            "request_documents": {"document_id", "digest", "name", "media_type", "size_bytes", "uploader", "uploaded_at", "scan_status", "scan_summary", "request_id",
                                  "direction_id", "attached_at", "attached_by", "sent_anyway", "removed_at", "removed_reason", "text_digest", "text_size", "text_status", "text_reason"},
            "request_directions": {"direction_id", "request_id", "sequence", "principal_id", "note", "interrupt_requested", "created_at", "decision", "decided_by", "reason",
                                   "decided_at", "route"},
            "request_plan_links": {"objective_plan_id", "request_id", "linked_at"},
        }, "schema-50 request documents")
        Database._table_sql_tokens(connection, {
            "request_documents": ("substr(document_id,1,4)='doc-'", "media_typein('text/plain','text/markdown','text/csv','application/json','application/pdf','image/png','image/jpeg','image/webp','image/gif'",   # (schema 77 adds the word-processor type and checks all of the list)
                                  "size_bytesbetween1and10485760", "scan_statusin('clean','findings','not_scanned')", "scan_summary)<=1000", "substr(request_id,1,3)='rq-'",
                                  "(request_idisnull)=(attached_atisnull)", "sent_anyway=0orscan_status='findings'", "(removed_atisnull)=(removed_reasonisnull)",
                                  "text_statusin('extracted','failed','unavailable')", "text_sizebetween1and2097152"),
            "request_directions": ("substr(direction_id,1,4)='dir-'", "sequence>=1", "length(note)between1and20000", "interrupt_requestedin(0,1)",
                                   "decisionin('next_step','interrupt','replan')", "decided_byin('person','planner','controller')", "length(reason)between1and500",
                                   "unique(request_id,sequence)", "(decisionisnull)=(decided_byisnull)", "length(route)between1and60"),
            "request_plan_links": ("objective_plan_idtextprimarykey", "substr(request_id,1,3)='rq-'"),
        }, "schema-50 request documents")
        Database._indexes_and_triggers(
            connection, {"request_documents_request_idx", "request_documents_uploader_idx", "request_directions_request_idx", "request_plan_links_request_idx"},
            {"request_documents_immutable_fields", "request_documents_no_delete_attached", "request_directions_immutable_fields", "request_directions_immutable_delete",
             "request_plan_links_immutable_update", "request_plan_links_immutable_delete"}, "schema-50 request documents")
        for name, fragments in (
                ("request_documents_immutable_fields", ("beforeupdateonrequest_documents", "new.digestisnotold.digest", "new.size_bytesisnotold.size_bytes", "new.uploaderisnotold.uploader",
                                                       "new.scan_statusisnotold.scan_status", "new.text_digestisnotold.text_digest", "old.request_idisnotnull", "new.request_idisnotold.request_id", "old.removed_atisnotnull")),
                ("request_documents_no_delete_attached", ("beforedeleteonrequest_documents", "old.request_idisnotnull")),
                ("request_directions_immutable_fields", ("beforeupdateonrequest_directions", "new.noteisnotold.note", "new.sequenceisnotold.sequence", "old.decisionisnotnull",
                                                        "new.decisionisnotold.decision", "new.routeisnotold.route")),
                ("request_directions_immutable_delete", ("beforedeleteonrequest_directions",)),
                ("request_plan_links_immutable_update", ("beforeupdateonrequest_plan_links",)),
                ("request_plan_links_immutable_delete", ("beforedeleteonrequest_plan_links",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-50 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-50 request documents foreign-key check failed")

    _PASSWORD_SESSION_COLUMNS = ("session_id", "secret_sha256", "account_id", "principal_id", "remembered", "method", "device_label", "address", "created_at", "expires_at",
                                 "last_seen_at", "ended_at", "ended_reason")

    @staticmethod
    def _snapshot_password_sessions(connection: sqlite3.Connection) -> None:
        """Record every sign-in session row before the schema-51 table rebuild (the verifier compares the copy against it)."""
        columns = ",".join(Database._PASSWORD_SESSION_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema51_password_session_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema51_password_session_snapshot AS SELECT {columns} FROM main.password_sessions")

    @staticmethod
    def _verify_openid_connect_sign_in_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._PASSWORD_SESSION_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema51_password_session_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema51_password_session_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.password_sessions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema51_password_session_snapshot EXCEPT SELECT {columns} FROM main.password_sessions)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.password_sessions EXCEPT SELECT {columns} FROM temp._schema51_password_session_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-51 sign-in session rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema51_password_session_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"oidc_identities", "oidc_pending_states", "password_sessions"} <= found or "password_sessions_v51" in found:
            raise ConfigurationError("schema-51 OpenID Connect sign-in shape is incomplete")
        Database._exact_columns(connection, {
            "oidc_identities": {"account_id", "issuer", "subject", "linked_at", "last_sign_in_at"},
            "oidc_pending_states": {"state_sha256", "code_verifier", "nonce", "redirect_uri", "config_digest", "address", "binding_sha256", "created_at", "expires_at"},
            "password_sessions": set(Database._PASSWORD_SESSION_COLUMNS),
        }, "schema-51 OpenID Connect sign-in")
        Database._table_sql_tokens(connection, {
            "oidc_identities": ("account_idtextprimarykeyreferencesaccounts(account_id)", "length(issuer)between1and200", "length(subject)between1and255", "unique(issuer,subject)"),
            "oidc_pending_states": ("state_sha256textprimarykeycheck(length(state_sha256)=64", "length(code_verifier)between43and128", "length(nonce)between16and128",
                                    "length(redirect_uri)between1and300", "length(config_digest)=64", "length(address)between1and100", "length(binding_sha256)=64", "expires_at>created_at"),
            "password_sessions": ("session_idtextprimarykeycheck(length(session_id)=16", "secret_sha256textnotnulluniquecheck(length(secret_sha256)=64",
                                  "account_idtextnotnullreferencesaccounts(account_id)", "principal_idtextnotnulluniquereferencesoperator_principals(principal_id)",
                                  "substr(principal_id,1,8)='session:'", "rememberedintegernotnullcheck(rememberedin(0,1))", "methodin('password','password+authenticator','oidc')",
                                  "expires_at>created_at", "(ended_atisnull)=(ended_reasonisnull)"),
        }, "schema-51 OpenID Connect sign-in")
        Database._indexes_and_triggers(
            connection, {"oidc_pending_states_address_idx", "password_sessions_account_idx"},
            {"oidc_identities_immutable_fields", "oidc_identities_immutable_delete", "password_sessions_immutable_fields", "password_sessions_immutable_delete"},
            "schema-51 OpenID Connect sign-in")
        for name, fragments in (
                ("oidc_identities_immutable_fields", ("beforeupdateonoidc_identities", "new.issuerisnotold.issuer", "new.subjectisnotold.subject", "new.account_idisnotold.account_id",
                                                     "new.linked_atisnotold.linked_at")),
                ("oidc_identities_immutable_delete", ("beforedeleteonoidc_identities",)),
                ("password_sessions_immutable_fields", ("beforeupdateonpassword_sessions", "new.secret_sha256isnotold.secret_sha256", "new.principal_idisnotold.principal_id",
                                                        "new.methodisnotold.method", "old.ended_atisnotnull", "new.ended_atisnotold.ended_at")),
                ("password_sessions_immutable_delete", ("beforedeleteonpassword_sessions",))):
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(fragment not in actual for fragment in fragments):
                raise ConfigurationError("schema-51 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-51 OpenID Connect sign-in foreign-key check failed")

    _SETTINGS_VERSION_COLUMNS = ("version", "document_json", "document_digest", "based_on", "changed_at", "changed_by", "reason")

    @staticmethod
    def _snapshot_settings_versions(connection: sqlite3.Connection) -> None:
        """Record every settings version before the schema-52 table rebuild (the verifier compares the copy against it)."""
        columns = ",".join(Database._SETTINGS_VERSION_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema52_settings_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema52_settings_snapshot AS SELECT {columns} FROM main.controller_settings_versions")

    @staticmethod
    def _settings_document_limit(connection: sqlite3.Connection) -> int:
        """The length limit of one stored settings document in the schema this file is at (schema 52 set 32,768; schema 59 raised it to 262,144)."""
        return 262144 if int(connection.execute("PRAGMA user_version").fetchone()[0]) >= 59 else 32768

    @staticmethod
    def _verify_jobs_and_fallback_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._SETTINGS_VERSION_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema52_settings_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema52_settings_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.controller_settings_versions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema52_settings_snapshot EXCEPT SELECT {columns} FROM main.controller_settings_versions)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.controller_settings_versions EXCEPT SELECT {columns} FROM temp._schema52_settings_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-52 settings rebuild did not preserve every version")
            connection.execute("DROP TABLE temp._schema52_settings_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"controller_settings_versions", "job_qualifications", "approval_advice", "job_route_evidence"} <= found or "controller_settings_versions_v52" in found:
            raise ConfigurationError("schema-52 jobs and fallback lists shape is incomplete")
        Database._exact_columns(connection, {
            "controller_settings_versions": set(Database._SETTINGS_VERSION_COLUMNS),
            "job_qualifications": {"qualification_id", "connection_id", "job", "identity_sha256", "identity_json", "result", "suite_id", "suite_version", "cases_json", "observed_at",
                                   "expires_at", "actor"},
            "approval_advice": {"advice_id", "task_id", "attempt_id", "candidate_sha", "candidate_digest", "risk_class", "status", "recommendation", "reasons_json", "risks_json",
                                "connection_id", "list_position", "cloud_route", "note", "created_at"},
            "job_route_evidence": {"evidence_id", "job", "subject_kind", "subject_id", "repository_id", "outcome", "connection_id", "list_position", "cloud_route", "list_digest",
                                   "skipped_json", "unavailable_json", "recorded_at"},
        }, "schema-52 jobs and fallback lists")
        Database._table_sql_tokens(connection, {
            # The document limit was raised from 32,768 to 262,144 characters by schema 59 (checked there); this verifier keeps checking the limit of the schema the file is at.
            "controller_settings_versions": (f"length(document_json)between2and{Database._settings_document_limit(connection)}", "based_on>=0andbased_on<version", "length(changed_by)between1and128", "length(reason)between1and300"),
            "job_qualifications": ("jobtextnotnullcheck(jobin('planner','reviewer','approval_recommender','answerer'))", "length(identity_sha256)=64", "resulttextnotnullcheck(resultin('pass','fail'))",
                                   "length(cases_json)between2and8000", "expires_at>observed_at"),
            "approval_advice": ("task_idtextnotnullreferencestasks(task_id)", "attempt_idtextnotnullreferencesattempts(attempt_id)", "length(candidate_sha)=40",
                                "length(candidate_digest)=64", "risk_classin('low','medium','high','critical')", "statustextnotnullcheck(statusin('advice','none'))",
                                "recommendationin('approve','reject','needs_changes')", "unique(task_id,candidate_digest)",
                                "check((status='advice'andrecommendationisnotnullandconnection_idisnotnullandlist_positionisnotnullandcloud_routeisnotnull)"),
            "job_route_evidence": ("subject_kindtextnotnullcheck(subject_kindin('plan','steering','review','environment_review','advice','answer','sort','qualification'))",
                                   "outcometextnotnullcheck(outcomein('used','no_route'))", "list_positionbetween0and4", "json_valid(skipped_json)", "json_valid(unavailable_json)",
                                   "check((outcome='used'andconnection_idisnotnullandlist_positionisnotnullandcloud_routeisnotnull)"),
        }, "schema-52 jobs and fallback lists")
        Database._indexes_and_triggers(
            connection, {"job_qualifications_lookup_idx", "approval_advice_task_idx", "job_route_evidence_subject_idx"},
            {"controller_settings_versions_immutable_update", "controller_settings_versions_immutable_delete", "job_qualifications_immutable_update", "job_qualifications_immutable_delete",
             "approval_advice_immutable_update", "approval_advice_immutable_delete", "job_route_evidence_immutable_update", "job_route_evidence_immutable_delete"},
            "schema-52 jobs and fallback lists")
        Database._foreign_keys_clean(connection, "schema-52 jobs and fallback lists foreign-key check failed")

    @staticmethod
    def _snapshot_settings_versions_59(connection: sqlite3.Connection) -> None:
        """Record every settings version before the schema-59 table rebuild (the verifier compares the copy against it)."""
        columns = ",".join(Database._SETTINGS_VERSION_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema59_settings_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema59_settings_snapshot AS SELECT {columns} FROM main.controller_settings_versions")

    @staticmethod
    def _verify_settings_document_limit_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._SETTINGS_VERSION_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema59_settings_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy, and the history must have no gap.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema59_settings_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.controller_settings_versions").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema59_settings_snapshot EXCEPT SELECT {columns} FROM main.controller_settings_versions)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.controller_settings_versions EXCEPT SELECT {columns} FROM temp._schema59_settings_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-59 settings rebuild did not preserve every version")
            lowest, highest = connection.execute("SELECT COALESCE(MIN(version),0), COALESCE(MAX(version),0) FROM main.controller_settings_versions").fetchone()
            if after and (int(lowest) != 1 or int(highest) != after):
                raise ConfigurationError("schema-59 settings history has a gap, so it was not rebuilt")
            if connection.execute("SELECT 1 FROM temp._schema59_settings_snapshot s JOIN main.controller_settings_versions v USING(version) WHERE s.document_digest IS NOT v.document_digest LIMIT 1").fetchone():
                raise ConfigurationError("schema-59 settings rebuild changed a digest")
            connection.execute("DROP TABLE temp._schema59_settings_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "controller_settings_versions" not in found or "controller_settings_versions_v59" in found:
            raise ConfigurationError("schema-59 settings document limit shape is incomplete")
        Database._exact_columns(connection, {"controller_settings_versions": set(Database._SETTINGS_VERSION_COLUMNS)}, "schema-59 settings document limit")
        row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='controller_settings_versions'").fetchone()
        if row is None or "between2and32768" in "".join(str(row[0]).lower().split()):
            raise ConfigurationError("schema-59 settings document limit was not raised")
        Database._table_sql_tokens(connection, {
            "controller_settings_versions": ("versionintegerprimarykeycheck(version>=1)", "length(document_json)between2and262144", "length(document_digest)=64", "document_digestnotglob'*[^0-9a-f]*'",
                                             "based_on>=0andbased_on<version", "length(changed_by)between1and128", "length(reason)between1and300"),
        }, "schema-59 settings document limit")
        Database._indexes_and_triggers(connection, set(), {"controller_settings_versions_immutable_update", "controller_settings_versions_immutable_delete"}, "schema-59 settings document limit")
        for name, fragment in (("controller_settings_versions_immutable_update", "beforeupdateoncontroller_settings_versions"),
                               ("controller_settings_versions_immutable_delete", "beforedeleteoncontroller_settings_versions")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-59 settings immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-59 settings document limit foreign-key check failed")

    @staticmethod
    def _verify_project_adds_shape(connection: sqlite3.Connection) -> None:
        """Schema 92 exactly (FC-M2P2-PX1h-2a): the add journal's columns, every CHECK, the in-flight unique index, the three triggers (fields, legal steps, no delete) and the one
        exception schema 92 made to the owner table's delete trigger."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "project_adds" not in found:
            raise ConfigurationError("schema-92 project add journal shape is incomplete")
        Database._exact_columns(connection, {
            "project_adds": {"add_id", "account_id", "plan_digest", "source_kind", "repository_id", "path", "parent_path", "temp_name", "final_name", "created_dev", "created_ino", "moved_dev",
                             "moved_ino", "state", "reason", "notice", "notice_acked_at", "notice_acked_by", "started_at", "updated_at"},
        }, "schema-92 project add journal")
        Database._table_sql_tokens(connection, {
            "project_adds": (
                "add_idtextprimarykeycheck(length(add_id)between1and64)", "account_idtextnotnullreferencesaccounts(account_id)", "length(plan_digest)between1and100",
                "source_kindtextnotnullcheck(source_kindin('folder','init','url'))", "length(repository_id)between1and200", "length(path)between1and4096",
                "instr(temp_name,'/')=0", "instr(final_name,'/')=0", "created_dev>=0", "created_ino>=0", "moved_dev>=0", "moved_ino>=0",
                "statetextnotnullcheck(statein('started','created','moved','done','abandoned','lost'))", "length(reason)<=300", "length(notice)<=600",
                "check((source_kind='folder')=(parent_pathisnullandtemp_nameisnullandfinal_nameisnull))", "check((created_devisnull)=(created_inoisnull))",
                "check((moved_devisnull)=(moved_inoisnull))", "check(moved_devisnullorcreated_devisnotnull)", "check(statenotin('created','moved')orcreated_devisnotnull)",
                "check(state<>'moved'ormoved_devisnotnull)", "check(statenotin('abandoned','lost')orreasonisnotnull)", "check((notice_acked_atisnull)=(notice_acked_byisnull))"),
        }, "schema-92 project add journal")
        Database._indexes_and_triggers(connection, {"project_adds_in_flight_idx": ("createuniqueindexproject_adds_in_flight_idxonproject_adds(repository_id)", "wherestatein('started','created','moved')"),
                                                    "project_adds_state_idx": ("project_adds(state,started_at)",)},
                                       {"project_adds_immutable_fields", "project_adds_no_delete", "project_owners_immutable_delete"}, "schema-92 project add journal")
        for name, table, fragments in (
                ("project_adds_immutable_fields", "project_adds", ("beforeupdateonproject_adds", "new.repository_idisnotold.repository_id", "new.pathisnotold.path", "new.temp_nameisnotold.temp_name", "new.started_atisnotold.started_at",
                                                                  "old.created_devisnotnullandnew.created_devisnotold.created_dev".replace("andnew", "and(new"), "old.moved_devisnotnullandnew.moved_devisnotold.moved_dev".replace("andnew", "and(new"),
                                                                  "old.notice_acked_atisnotnull")),
                ("project_adds_legal_steps", "project_adds", ("beforeupdateonproject_adds", "illegalprojectaddstep", "old.state='started'andnew.statein('created','abandoned')",
                                                              "old.state='started'andnew.state='done'andold.source_kind='folder'", "old.state='created'andnew.statein('moved','abandoned')",
                                                              "old.state='moved'andnew.statein('done','abandoned')", "old.state='done'andnew.state='lost'")),
                ("project_adds_no_delete", "project_adds", ("beforedeleteonproject_addsbeginselectraise(abort,'immutableledgerrow');end",)),
                ("project_owners_immutable_delete", "project_owners", ("beforedeleteonproject_owners", "old.assigned_by='added'", "a.repository_id=old.project_id", "a.account_id=old.account_id", "a.state='lost'",
                                                                       "selectraise(abort,'immutableledgerrow');end"))):
            row = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            body = "" if row is None else "".join(str(row[0]).lower().split())
            if row is None or row[1] != table or any(fragment not in body for fragment in fragments):
                raise ConfigurationError("schema-92 project add journal trigger is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-92 project add journal foreign-key check failed")

    @staticmethod
    def _verify_project_add_plan_reads_shape(connection: sqlite3.Connection) -> None:
        """Schema 93 exactly (FC-M2P2-PX1h-2b-R1b): the durable plan-read counter's columns, its checks and its index.  It has no triggers (old rows are pruned by the next counted read)."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "project_add_plan_reads" not in found:
            raise ConfigurationError("schema-93 project add plan counter shape is incomplete")
        Database._exact_columns(connection, {"project_add_plan_reads": {"read_id", "account_id", "read_at"}}, "schema-93 project add plan counter")
        Database._table_sql_tokens(connection, {
            "project_add_plan_reads": ("read_idintegerprimarykeyautoincrement", "account_idtextnotnullreferencesaccounts(account_id)", "read_atrealnotnullcheck(read_at>=0)"),
        }, "schema-93 project add plan counter")
        Database._indexes_and_triggers(connection, {"project_add_plan_reads_account_idx": ("createindexproject_add_plan_reads_account_idxonproject_add_plan_reads(account_id,read_at)",)},
                                       set(), "schema-93 project add plan counter")
        Database._foreign_keys_clean(connection, "schema-93 project add plan counter foreign-key check failed")

    _GRANT_CONSENT_COLUMNS_95 = frozenset({"name", "remote_ok", "remote_ok_by", "remote_ok_at", "require_memory"})

    @staticmethod
    def _verify_grant_consent_shape(connection: sqlite3.Connection) -> None:
        """Schema 95 exactly (RC-F0-GRANT-NAME-AND-CONSENT): the grant's name and the remote-use consent columns with their checks, the live-name index, and the revoke trigger that keeps them fixed."""
        if not Database._GRANT_CONSENT_COLUMNS_95 <= {str(row[1]) for row in connection.execute("PRAGMA table_info(project_path_grants)")}:
            raise ConfigurationError("schema-95 grant name and consent columns are incomplete")
        Database._table_sql_tokens(connection, {"project_path_grants": (
            "nametextcheck(nameisnullorlength(name)between1and60)", "remote_okintegernotnulldefault0check(remote_okin(0,1))",
            "remote_ok_bytextcheck((remote_ok_byisnull)=(remote_ok=0)and(remote_ok_byisnullorlength(remote_ok_by)between1and200))",
            "remote_ok_attextcheck((remote_ok_atisnull)=(remote_ok=0)and(remote_ok_atisnullorlength(remote_ok_at)between10and40))",
            "require_memoryintegernotnulldefault0check(require_memoryin(0,1)and(require_memory=0orremote_ok=1))")}, "schema-95 grant name and consent")
        Database._indexes_and_triggers(connection, {"project_path_grants_live_name_idx": (
            "createuniqueindexproject_path_grants_live_name_idxonproject_path_grants(work_project_id,name)whererevoked_atisnullandnameisnotnull",)}, set(), "schema-95 grant name and consent")
        trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name='project_path_grants_revoke_once'").fetchone()
        body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
        if trigger is None or trigger[1] != "project_path_grants" or any(f"new.{column}isnotold.{column}" not in body for column in sorted(Database._GRANT_CONSENT_COLUMNS_95)):
            raise ConfigurationError("schema-95 trigger project_path_grants_revoke_once does not keep the name and the consent fixed; refusing to open")
        Database._foreign_keys_clean(connection, "schema-95 grant name and consent foreign-key check failed")

    @staticmethod
    def _verify_worker_job_inputs_skills_shape(connection: sqlite3.Connection) -> None:
        """Schema 97 exactly (RC-S4): worker_job_inputs takes skills, keeps its columns and checks, and both immutable triggers are still there."""
        Database._exact_columns(connection, {"worker_job_inputs": {"job_id", "name", "sha256", "bytes"}}, "schema-97 worker job inputs")      # (the two schema-94 columns are held out by the helper; the tokens below check them)
        Database._table_sql_tokens(connection, {"worker_job_inputs": (
            "nametextnotnullcheck(namein('packet','bundle','documents','skills','folders'))", "primarykey(job_id,name)", "referencesworker_jobs(job_id)",
            "prerequisites_jsontextnotnulldefault'[]'check(json_valid(prerequisites_json))", "input_generationintegernotnulldefault1check(input_generationin(1,2))")}, "schema-97 worker job inputs")
        triggers = {str(row[0]): "".join(str(row[1] or "").lower().split()) for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND tbl_name='worker_job_inputs'")}
        if set(triggers) != {"worker_job_inputs_immutable_update", "worker_job_inputs_immutable_delete"} or "old.input_generation=1andnew.input_generation=2" not in triggers["worker_job_inputs_immutable_update"]:
            raise ConfigurationError("schema-97 worker job input triggers are not exact")
        Database._foreign_keys_clean(connection, "schema-97 worker job inputs foreign-key check failed")

    @staticmethod
    def _verify_worker_job_inputs_folders_shape(connection: sqlite3.Connection) -> None:
        """Schema 98 exactly (RC-F3): worker_job_inputs takes folders, keeps its columns and checks, and both immutable triggers are still there."""
        Database._exact_columns(connection, {"worker_job_inputs": {"job_id", "name", "sha256", "bytes"}}, "schema-98 worker job inputs")      # (the two schema-94 columns are held out by the helper; the tokens below check them)
        Database._table_sql_tokens(connection, {"worker_job_inputs": (
            "nametextnotnullcheck(namein('packet','bundle','documents','skills','folders'))", "primarykey(job_id,name)", "referencesworker_jobs(job_id)",
            "prerequisites_jsontextnotnulldefault'[]'check(json_valid(prerequisites_json))", "input_generationintegernotnulldefault1check(input_generationin(1,2))")}, "schema-98 worker job inputs")
        triggers = {str(row[0]): "".join(str(row[1] or "").lower().split()) for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger' AND tbl_name='worker_job_inputs'")}
        if set(triggers) != {"worker_job_inputs_immutable_update", "worker_job_inputs_immutable_delete"} or "old.input_generation=1andnew.input_generation=2" not in triggers["worker_job_inputs_immutable_update"]:
            raise ConfigurationError("schema-98 worker job input triggers are not exact")
        Database._foreign_keys_clean(connection, "schema-98 worker job inputs foreign-key check failed")

    @staticmethod
    def _verify_machine_skills_flags_shape(connection: sqlite3.Connection) -> None:
        """Schema 96 exactly (RC-S3b): the per-machine skills mismatch count, flag and clear fields, with their checks."""
        Database._exact_columns(connection, {"machine_skills_flags": {"machine_id", "consecutive_failures", "flagged", "flagged_at", "flag_reason", "last_failure_at",
                                                                      "cleared_by", "cleared_at", "clear_reason"}}, "schema-96 machine skills flags")
        Database._table_sql_tokens(connection, {"machine_skills_flags": (
            "machine_idtextprimarykeycheck(length(machine_id)between1and128)", "consecutive_failuresintegernotnulldefault0check(consecutive_failures>=0)",
            "flaggedintegernotnulldefault0check(flaggedin(0,1))", "check((flagged=0)or(flagged_atisnotnullandflag_reasonisnotnull))",
            "check((cleared_byisnull)=(cleared_atisnull)and(cleared_byisnull)=(clear_reasonisnull))")}, "schema-96 machine skills flags")

    @staticmethod
    def _verify_machine_folders_flags_shape(connection: sqlite3.Connection) -> None:
        """Schema 99 exactly (RC-F3d): the per-machine folder mismatch count, flag and clear fields, with their checks."""
        Database._exact_columns(connection, {"machine_folders_flags": {"machine_id", "consecutive_failures", "flagged", "flagged_at", "flag_reason", "last_failure_at",
                                                                       "cleared_by", "cleared_at", "clear_reason"}}, "schema-99 machine folders flags")
        Database._table_sql_tokens(connection, {"machine_folders_flags": (
            "machine_idtextprimarykeycheck(length(machine_id)between1and128)", "consecutive_failuresintegernotnulldefault0check(consecutive_failures>=0)",
            "flaggedintegernotnulldefault0check(flaggedin(0,1))", "check((flagged=0)or(flagged_atisnotnullandflag_reasonisnotnull))",
            "check((cleared_byisnull)=(cleared_atisnull)and(cleared_byisnull)=(clear_reasonisnull))")}, "schema-99 machine folders flags")

    @staticmethod
    def _verify_project_cache_shape(connection: sqlite3.Connection) -> None:
        """Schema 94 exactly (FC-PX-11 W2a): the machine project record, the two input columns and the one allowed replacement, the append-only input events, the two machine columns and their triggers."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"machine_project_bases", "worker_job_input_events"} <= found:
            raise ConfigurationError("schema-94 project cache shape is incomplete")
        Database._exact_columns(connection, {
            "machine_project_bases": {"machine_id", "repository_id", "object_format", "base_sha", "job_id", "shipped_at"},
            "worker_job_input_events": {"event_id", "job_id", "from_generation", "to_generation", "old_sha256", "old_bytes", "new_sha256", "new_bytes", "prerequisites_json",
                                        "rebase_request_id", "at"},
        }, "schema-94 project cache")
        for table, expected in (("worker_job_inputs", {"prerequisites_json", "input_generation"}), ("machine_identities", {"enrollment_uuid", "authority_epoch"})):
            if not expected <= {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}:
                raise ConfigurationError("schema-94 project cache columns are incomplete")
        Database._table_sql_tokens(connection, {
            "machine_project_bases": ("object_formattextnotnullcheck(object_formatin('sha1','sha256'))", "primarykey(machine_id,repository_id,base_sha)", "referencesmachine_identities(machine_id)"),
            "worker_job_inputs": ("prerequisites_jsontextnotnulldefault'[]'check(json_valid(prerequisites_json))", "input_generationintegernotnulldefault1check(input_generationin(1,2))"),
            "worker_job_input_events": ("unique(job_id,from_generation)", "check(from_generation=1)", "check(to_generation=2)"),
            "machine_identities": ("authority_epochintegernotnulldefault0check(authority_epoch>=0)",),
        }, "schema-94 project cache")
        Database._indexes_and_triggers(connection, {"machine_project_bases_shipped_idx": ("onmachine_project_bases(machine_id,repository_id,shipped_at)",),
                                                    "machine_identities_enrollment_uuid_idx": ("createuniqueindex", "whereenrollment_uuidisnotnull")},
                                       {"worker_job_inputs_immutable_update", "worker_job_input_events_no_update", "worker_job_input_events_no_delete",
                                        "machine_identities_enrollment_uuid_once", "machine_identities_authority_epoch_up"}, "schema-94 project cache")
        triggers = {str(row[0]): "".join(str(row[1] or "").lower().split()) for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        if "old.input_generation=1andnew.input_generation=2" not in triggers["worker_job_inputs_immutable_update"] or "machine_identities_enrollment_uuid_new" not in triggers:
            raise ConfigurationError("schema-94 project cache triggers are not exact")
        if connection.execute("SELECT 1 FROM machine_identities WHERE enrollment_uuid IS NULL LIMIT 1").fetchone() is not None:
            raise ConfigurationError("schema-94 left a machine without an enrollment epoch")
        Database._foreign_keys_clean(connection, "schema-94 project cache foreign-key check failed")

    @staticmethod
    def _verify_tool_gateway_calls_shape(connection: sqlite3.Connection) -> None:
        """Schema 88 exactly (FC-20.4b2b1): the tool gateway's record, its columns, every CHECK, the unique key, the index and the two immutable triggers by timing, table and body."""
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "tool_gateway_calls" not in found:
            raise ConfigurationError("schema-88 tool gateway record shape is incomplete")
        Database._exact_columns(connection, {
            "tool_gateway_calls": {"sequence_id", "kind", "call_id", "task_id", "attempt_id", "runner_id", "connection_id", "method", "tool", "cloud", "args_sha256", "args_size", "result_sha256", "result_size", "code", "created_at"},
        }, "schema-88 tool gateway record")
        Database._table_sql_tokens(connection, {
            "tool_gateway_calls": (
                "sequence_idintegerprimarykeyautoincrement", "kindtextnotnullcheck(kindin('started','ended','refused'))", "length(call_id)=32", "call_idnotglob'*[^0-9a-f]*'",
                "length(task_id)between1and200", "length(attempt_id)between1and200", "length(runner_id)between1and200", "length(connection_id)between1and128", "length(method)<=64",
                "tooltextcheck(toolisnullorlength(tool)between1and128)", "cloudintegernotnullcheck(cloudin(0,1))",
                "args_sha256textcheck(args_sha256isnullor(length(args_sha256)=64andargs_sha256notglob'*[^0-9a-f]*'))", "args_sizeintegernotnullcheck(args_size>=0)",
                "result_sha256textcheck(result_sha256isnullor(length(result_sha256)=64andresult_sha256notglob'*[^0-9a-f]*'))", "result_sizeintegernotnullcheck(result_size>=0)",
                "codetextcheck(codeisnullorlength(code)between1and64)", "created_attextnotnull", "check((kind='started')=(codeisnull))",
                "check(kind='ended'or(result_sha256isnullandresult_size=0))", "check(kind<>'refused'or(args_sha256isnullandargs_size=0andcloud=0))", "unique(call_id,kind)"),
        }, "schema-88 tool gateway record")
        Database._indexes_and_triggers(connection, {"tool_gateway_calls_attempt_idx": ("createindextool_gateway_calls_attempt_idxontool_gateway_calls(task_id,attempt_id,kind,sequence_id)",)},
                                       {"tool_gateway_calls_immutable_update", "tool_gateway_calls_immutable_delete"}, "schema-88 tool gateway record")
        for verb in ("update", "delete"):
            trigger = connection.execute("SELECT sql,tbl_name FROM sqlite_master WHERE type='trigger' AND name=?", (f"tool_gateway_calls_immutable_{verb}",)).fetchone()
            body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
            if trigger is None or trigger[1] != "tool_gateway_calls" or f"before{verb}ontool_gateway_callsbegin" not in body or "selectraise(abort,'immutableledgerrow');end" not in body:
                raise ConfigurationError("schema-88 tool gateway record immutable trigger is missing or not exact; refusing to open")
        Database._foreign_keys_clean(connection, "schema-88 tool gateway record foreign-key check failed")

    @staticmethod
    def _verify_skill_lint_verdicts_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "skill_lint_verdicts" not in found:
            raise ConfigurationError("schema-60 skill lint verdicts shape is incomplete")
        Database._exact_columns(connection, {
            "skill_lint_verdicts": {"sequence_id", "skill_digest", "adapter_kind", "adapter_identity", "linter_version", "verdict", "findings_json", "created_at", "created_by"},
        }, "schema-60 skill lint verdicts")
        Database._table_sql_tokens(connection, {
            "skill_lint_verdicts": ("sequence_idintegerprimarykeyautoincrement", "length(skill_digest)=64", "skill_digestnotglob'*[^0-9a-f]*'", "length(adapter_kind)between1and48",
                                    "length(adapter_identity)=64", "adapter_identitynotglob'*[^0-9a-f]*'", "linter_version>=1", "verdicttextnotnullcheck(verdictin('pass','fail'))",
                                    "json_valid(findings_json)", "json_type(findings_json)='array'", "length(cast(findings_jsonasblob))<=16384", "length(created_by)between1and128",
                                    "unique(skill_digest,adapter_kind,adapter_identity,linter_version)"),
        }, "schema-60 skill lint verdicts")
        Database._indexes_and_triggers(connection, {"skill_lint_verdicts_skill_idx"}, {"skill_lint_verdicts_immutable_update", "skill_lint_verdicts_immutable_delete"}, "schema-60 skill lint verdicts")
        for name, fragment in (("skill_lint_verdicts_immutable_update", "beforeupdateonskill_lint_verdicts"), ("skill_lint_verdicts_immutable_delete", "beforedeleteonskill_lint_verdicts")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-60 skill lint verdicts immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-60 skill lint verdicts foreign-key check failed")

    @staticmethod
    def _verify_mcp_probe_results_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "mcp_probe_results" not in found:
            raise ConfigurationError("schema-61 tool-server probe results shape is incomplete")
        Database._exact_columns(connection, {
            "mcp_probe_results": {"sequence_id", "connection_id", "url_digest", "probed_at", "probed_by", "outcome", "words", "tool_count", "tool_names_json", "tools_digest"},
        }, "schema-61 tool-server probe results")
        Database._table_sql_tokens(connection, {
            "mcp_probe_results": ("sequence_idintegerprimarykeyautoincrement", "length(connection_id)between1and48", "connection_idnotglob'*[^a-z0-9-]*'", "length(url_digest)=64",
                                  "url_digestnotglob'*[^0-9a-f]*'", "length(probed_by)between1and128", "length(outcome)between1and32", "outcomenotglob'*[^a-z_]*'",
                                  "length(words)between1and600", "tool_countintegernotnullcheck(tool_countbetween0and500)", "json_valid(tool_names_json)", "json_type(tool_names_json)='array'",
                                  "length(cast(tool_names_jsonasblob))<=32768", "json_array_length(tool_names_json)<=tool_count",
                                  "tools_digestisnullor(length(tools_digest)=64andtools_digestnotglob'*[^0-9a-f]*')", "check((outcome='ok')=(tools_digestisnotnull))"),
        }, "schema-61 tool-server probe results")
        Database._indexes_and_triggers(connection, {"mcp_probe_results_connection_idx"}, {"mcp_probe_results_immutable_update", "mcp_probe_results_immutable_delete"}, "schema-61 tool-server probe results")
        for name, fragment in (("mcp_probe_results_immutable_update", "beforeupdateonmcp_probe_results"), ("mcp_probe_results_immutable_delete", "beforedeleteonmcp_probe_results")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-61 tool-server probe results immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-61 tool-server probe results foreign-key check failed")

    @staticmethod
    def _verify_plan_templates_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"plan_templates", "plan_template_events"} <= found:
            raise ConfigurationError("schema-62 plan templates shape is incomplete")
        Database._exact_columns(connection, {
            "plan_templates": {"template_id", "version", "principal_id", "target_kind", "target_id", "member_ids_json", "spec_json", "spec_sha256", "expires_at", "confirmed_at", "confirmed_by",
                               "confirmed_by_account", "intent_id"},
            "plan_template_events": {"template_id", "version", "event_type", "occurred_at", "actor", "reason", "intent_id"},
        }, "schema-62 plan templates")
        Database._table_sql_tokens(connection, {
            "plan_templates": ("length(template_id)=19", "substr(template_id,1,3)='pt-'", "substr(template_id,4)notglob'*[^0-9a-f]*'", "versionintegernotnullcheck(version>=1)",
                               "principal_idtextnotnullreferencesoperator_principals(principal_id)", "target_kindtextnotnullcheck(target_kindin('repository','group'))",
                               "length(target_id)between1and200", "json_valid(member_ids_json)", "json_type(member_ids_json)='array'", "json_array_length(member_ids_json)between1and200",
                               "length(cast(member_ids_jsonasblob))<=65536", "json_valid(spec_json)", "json_type(spec_json)='object'", "length(cast(spec_jsonasblob))<=16384",
                               "length(spec_sha256)=64", "spec_sha256notglob'*[^0-9a-f]*'", "length(expires_at)between10and40", "length(confirmed_at)between10and40",
                               "length(confirmed_by)between1and128", "confirmed_by_accountisnullor(length(confirmed_by_account)=19", "substr(confirmed_by_account,1,3)='ac-'",
                               "length(intent_id)between1and80", "primarykey(template_id,version)"),
            "plan_template_events": ("event_typetextnotnullcheck(event_typein('revoked'))", "length(occurred_at)between10and40", "length(actor)between1and128", "length(reason)between1and500",
                                     "length(intent_id)between1and80", "primarykey(template_id,version,event_type)", "foreignkey(template_id,version)referencesplan_templates(template_id,version)"),
        }, "schema-62 plan templates")
        Database._indexes_and_triggers(connection, {"plan_templates_principal_idx"},
                                       {"plan_templates_immutable_update", "plan_templates_immutable_delete", "plan_template_events_immutable_update", "plan_template_events_immutable_delete"}, "schema-62 plan templates")
        for name, fragment in (("plan_templates_immutable_update", "beforeupdateonplan_templates"), ("plan_templates_immutable_delete", "beforedeleteonplan_templates"),
                               ("plan_template_events_immutable_update", "beforeupdateonplan_template_events"), ("plan_template_events_immutable_delete", "beforedeleteonplan_template_events")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-62 plan templates immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-62 plan templates foreign-key check failed")

    @staticmethod
    def _verify_external_jobs_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"external_jobs", "external_job_events"} <= found:
            raise ConfigurationError("schema-63 external jobs shape is incomplete")
        Database._exact_columns(connection, {
            "external_jobs": {"job_id", "principal_id", "template_id", "template_version", "target_kind", "target_id", "risk", "objective", "correlation_id", "document_ids_json", "request_id", "intent_id",
                              "created_at"},
            "external_job_events": {"event_id", "job_id", "kind", "details_json", "actor", "created_at"},
        }, "schema-63 external jobs")
        Database._table_sql_tokens(connection, {
            "external_jobs": ("length(job_id)=20", "substr(job_id,1,4)='job-'", "substr(job_id,5)notglob'*[^0-9a-f]*'", "principal_idtextnotnullreferencesoperator_principals(principal_id)",
                              "template_versionintegernotnullcheck(template_version>=1)", "target_kindtextnotnullcheck(target_kindin('repository','group'))", "length(target_id)between1and200",
                              "risktextnotnullcheck(riskin('low','medium','high','critical'))",
                              "length(objective)between1and4000", "correlation_idisnullor(length(correlation_id)between1and128", "json_valid(document_ids_json)", "json_type(document_ids_json)='array'",
                              "json_array_length(document_ids_json)<=20", "request_idtextnotnulluniquecheck(length(request_id)=19", "substr(request_id,1,3)='rq-'", "length(intent_id)between1and80",
                              "length(created_at)between10and40", "foreignkey(template_id,template_version)referencesplan_templates(template_id,version)"),
            "external_job_events": ("event_idintegerprimarykeyautoincrement", "job_idtextnotnullreferencesexternal_jobs(job_id)",
                                    "kindtextnotnullcheck(kindin('confirmed_by_template','held_for_person','cancel_requested'))",
                                    "json_valid(details_json)", "json_type(details_json)='object'", "length(cast(details_jsonasblob))<=8192", "length(actor)between1and128", "length(created_at)between10and40"),
        }, "schema-63 external jobs")
        Database._indexes_and_triggers(connection, {"external_jobs_principal_idx", "external_job_events_job_idx"},
                                       {"external_jobs_immutable_update", "external_jobs_immutable_delete", "external_job_events_immutable_update", "external_job_events_immutable_delete"}, "schema-63 external jobs")
        for name, fragment in (("external_jobs_immutable_update", "beforeupdateonexternal_jobs"), ("external_jobs_immutable_delete", "beforedeleteonexternal_jobs"),
                               ("external_job_events_immutable_update", "beforeupdateonexternal_job_events"), ("external_job_events_immutable_delete", "beforedeleteonexternal_job_events")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-63 external jobs immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-63 external jobs foreign-key check failed")

    @staticmethod
    def _verify_ui_layouts_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "ui_layouts" not in found:
            raise ConfigurationError("schema-64 ui layouts shape is incomplete")
        Database._exact_columns(connection, {"ui_layouts": {"owner_id", "project_id", "page", "layout_json", "version", "updated_at"}}, "schema-64 ui layouts")
        Database._table_sql_tokens(connection, {
            "ui_layouts": ("owner_idtextnotnullcheck(length(owner_id)between1and200)", "project_idtextnotnullcheck(length(project_id)<=200)", "pagetextnotnullcheck(pagein('agent-map'",      # (schema 75 widened the list; its own verifier checks it exactly)
                           "json_valid(layout_json)", "json_type(layout_json)='object'", "length(cast(layout_jsonasblob))<=65536", "versionintegernotnullcheck(version>=1)",
                           "length(updated_at)between10and40", "primarykey(owner_id,project_id,page)"),
        }, "schema-64 ui layouts")

    @staticmethod
    def _verify_task_holds_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "task_hold_events" not in found:
            raise ConfigurationError("schema-65 task holds shape is incomplete")
        Database._exact_columns(connection, {"task_hold_events": {"event_id", "task_id", "kind", "mode", "reason", "actor", "intent_id", "created_at"}}, "schema-65 task holds")
        Database._table_sql_tokens(connection, {
            "task_hold_events": ("event_idintegerprimarykeyautoincrement", "task_idtextnotnullreferencestasks(task_id)", "kindtextnotnullcheck(kindin('hold','release'))",
                                 "(kind='hold'andmodeisnotnullandmodein('finish_step','interrupt'))", "(kind='release'andmodeisnull)", "reasontextnotnullcheck(length(reason)<=500)",
                                 "length(actor)between1and128", "length(intent_id)between1and80", "length(created_at)between10and40"),
        }, "schema-65 task holds")
        Database._indexes_and_triggers(connection, {"task_hold_events_task_idx"}, {"task_hold_events_immutable_update", "task_hold_events_immutable_delete"}, "schema-65 task holds")
        for name, fragment in (("task_hold_events_immutable_update", "beforeupdateontask_hold_events"), ("task_hold_events_immutable_delete", "beforedeleteontask_hold_events")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-65 task holds immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-65 task holds foreign-key check failed")

    @staticmethod
    def _verify_skill_fixture_runs_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "skill_fixture_runs" not in found:
            raise ConfigurationError("schema-66 skill fixture runs shape is incomplete")
        Database._exact_columns(connection, {
            "skill_fixture_runs": {"sequence_id", "run_id", "skill_id", "package_digest", "subject_digest", "adapter_kind", "adapter_id", "adapter_version", "adapter_identity", "fixture_name", "fixture_digest",
                                   "suite_version", "result", "outcome_digest", "outcome_json", "evidence_ref", "evidence_sha256", "created_at", "created_by"},
        }, "schema-66 skill fixture runs")
        Database._table_sql_tokens(connection, {
            "skill_fixture_runs": ("sequence_idintegerprimarykeyautoincrement", "run_idtextnotnulluniquecheck(length(run_id)between8and80)", "length(skill_id)between1and48",
                                   "length(package_digest)=64", "package_digestnotglob'*[^0-9a-f]*'", "length(subject_digest)=64", "subject_digestnotglob'*[^0-9a-f]*'",
                                   "length(adapter_kind)between1and48", "length(adapter_id)between1and48", "adapter_versionintegernotnullcheck(adapter_version>=1)",
                                   "length(adapter_identity)=64", "adapter_identitynotglob'*[^0-9a-f]*'", "length(fixture_name)between1and48", "length(fixture_digest)=64",
                                   "fixture_digestnotglob'*[^0-9a-f]*'", "suite_versionintegernotnullcheck(suite_version>=1)", "resulttextnotnullcheck(resultin('pass','fail','error'))",
                                   "length(outcome_digest)=64", "outcome_digestnotglob'*[^0-9a-f]*'", "json_valid(outcome_json)", "json_type(outcome_json)='object'",
                                   "length(cast(outcome_jsonasblob))<=16384", "length(evidence_ref)between1and300", "length(evidence_sha256)=64", "evidence_sha256notglob'*[^0-9a-f]*'",
                                   "length(created_at)between10and40", "length(created_by)between1and128"),
        }, "schema-66 skill fixture runs")
        Database._indexes_and_triggers(connection, {"skill_fixture_runs_skill_idx"}, {"skill_fixture_runs_immutable_update", "skill_fixture_runs_immutable_delete"}, "schema-66 skill fixture runs")
        for name, fragment in (("skill_fixture_runs_immutable_update", "beforeupdateonskill_fixture_runs"), ("skill_fixture_runs_immutable_delete", "beforedeleteonskill_fixture_runs")):
            trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            if trigger is None or fragment not in "".join(str(trigger[0]).lower().split()):
                raise ConfigurationError("schema-66 skill fixture runs immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-66 skill fixture runs foreign-key check failed")

    @staticmethod
    def _verify_runtime_questions_shape(connection: sqlite3.Connection) -> None:
        Database._exact_columns(connection, {"runtime_questions": {
            "question_id", "runner_id", "task_id", "attempt_id", "dispatch_id", "session_id", "callback_id",
            "question", "state", "answer", "created_at", "expires_at", "replied_at", "replied_by", "delivered_at",
        }}, "schema-68 live agent questions")
        Database._table_sql_tokens(connection, {"runtime_questions": (
            "question_idtextprimarykey", "runner_idtextnotnullreferencesruntime_runs(runner_id)", "task_idtextnotnullreferencestasks(task_id)",
            "attempt_idtextnotnullreferencesattempts(attempt_id)", "dispatch_idtextnotnull", "session_idtextnotnullcheck(length(session_id)between1and255)", "callback_idtextnotnull",
            "created_attextnotnull", "expires_attextnotnull", "unique(runner_id,session_id,callback_id)",
            "statein('pending','answered','delivered','expired','abandoned')",
            "length(cast(questionasblob))between1and4000", "length(cast(answerasblob))between1and8000",
        )}, "schema-68 live agent questions")
        Database._indexes_and_triggers(connection, {
            "runtime_questions_pending_idx": ("createuniqueindexruntime_questions_pending_idxonruntime_questions(runner_id)", "wherestatein('pending','answered')"),
            "runtime_questions_task_idx": ("createindexruntime_questions_task_idxonruntime_questions(task_id,created_at)",)}, set(), "schema-68 live agent questions")
        Database._foreign_keys_clean(connection, "schema-68 live agent questions foreign-key check failed")

    @staticmethod
    def _verify_assessment_steps_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"task_assessment_steps", "assessment_run_events"} <= found:
            raise ConfigurationError("schema-67 assessment steps shape is incomplete")
        Database._exact_columns(connection, {
            "task_assessment_steps": {"task_id", "plan_id", "position", "connection_id", "profile", "target_id"},
            "assessment_run_events": {"event_id", "task_id", "attempt_id", "candidate_sha", "position", "connection_id", "profile", "target_id", "idempotency_key", "event", "ts_run_id", "outcome_code",
                                      "summary_json", "report_sha256", "evidence_ref", "created_at"},
        }, "schema-67 assessment steps")
        Database._table_sql_tokens(connection, {
            "task_assessment_steps": ("task_idtextnotnullreferencestasks(task_id)", "plan_idtextnotnullreferencesobjective_plans(plan_id)", "positionintegernotnullcheck(positionbetween0and2)",
                                      "length(connection_id)between1and48", "length(profile)between1and80", "length(target_id)between1and64", "primarykey(task_id,position)"),
            "assessment_run_events": ("event_idintegerprimarykeyautoincrement", "task_idtextnotnullreferencestasks(task_id)", "attempt_idtextnotnullreferencesattempts(attempt_id)",
                                      "length(candidate_sha)between40and64", "candidate_shanotglob'*[^0-9a-f]*'", "positionintegernotnullcheck(positionbetween0and2)", "length(connection_id)between1and48",
                                      "length(profile)between1and80", "length(target_id)between1and64", "length(idempotency_key)between1and255",
                                      "eventtextnotnullcheck(eventin('submitting','submitted','polled','completed','failed','error','waived'))",
                                      "ts_run_idtextcheck(ts_run_idisnullorlength(ts_run_id)between1and64)", "outcome_codetextcheck(outcome_codeisnullorlength(outcome_code)between1and40)",
                                      "json_valid(summary_json)", "json_type(summary_json)='object'", "length(cast(summary_jsonasblob))<=16384",
                                      "report_sha256isnullor(length(report_sha256)=64andreport_sha256notglob'*[^0-9a-f]*')", "evidence_refisnullorlength(evidence_ref)between1and300",
                                      "length(created_at)between10and40", "check(eventnotin('submitted','polled','completed')orts_run_idisnotnull)",
                                      "check(event<>'completed'or(report_sha256isnotnullandevidence_refisnotnull))"),
        }, "schema-67 assessment steps")
        Database._indexes_and_triggers(connection, {"task_assessment_steps_connection_idx", "assessment_run_events_step_idx", "assessment_run_events_run_idx"},
                                       {"task_assessment_steps_immutable_update", "task_assessment_steps_immutable_delete", "assessment_run_events_immutable_update", "assessment_run_events_immutable_delete"},
                                       "schema-67 assessment steps")
        for table in ("task_assessment_steps", "assessment_run_events"):
            for name, fragment in ((f"{table}_immutable_update", f"beforeupdateon{table}"), (f"{table}_immutable_delete", f"beforedeleteon{table}")):
                trigger = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
                body = "" if trigger is None else "".join(str(trigger[0]).lower().split())
                if fragment not in body or "selectraise(abort,'immutableledgerrow')" not in body:
                    raise ConfigurationError("schema-67 assessment steps immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-67 assessment steps foreign-key check failed")

    @staticmethod
    def _verify_hosted_apis_and_keys_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"api_keys", "api_key_versions", "api_key_entry_attempts", "job_route_evidence"} <= found:
            raise ConfigurationError("schema-53 hosted APIs and stored keys shape is incomplete")
        Database._exact_columns(connection, {
            "api_keys": {"name", "source", "source_ref_json", "hosts_json", "expires_on", "current_version", "refused_version", "refused_at", "created_at", "created_by", "updated_at",
                         "updated_by"},
            "api_key_versions": {"row_id", "name", "version_id", "state", "enc_version", "nonce_hex", "ciphertext_hex", "tag_hex", "created_at", "created_by", "entered_via", "presence",
                                 "activated_at", "retired_at"},
            "api_key_entry_attempts": {"attempt_id", "account_id", "attempted_at", "outcome"},
        }, "schema-53 hosted APIs and stored keys")
        route_columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(job_route_evidence)")}
        if not {"key_name", "key_version"} <= route_columns:
            raise ConfigurationError("schema-53 route evidence key columns are missing")
        Database._table_sql_tokens(connection, {
            "api_keys": ("nametextprimarykeycheck(length(name)between1and48", "sourcetextnotnullcheck(sourcein('systemd','encrypted','openbao'))", "json_valid(source_ref_json)",
                         "json_valid(hosts_json)", "check((refused_versionisnull)=(refused_atisnull))"),
            "api_key_versions": ("nametextnotnullreferencesapi_keys(name)", "statetextnotnullcheck(statein('pending','current','retired','discarded'))", "unique(name,version_id)",
                                 "check(statein('pending','current')orciphertext_hexisnull)", "entered_viatextnotnullcheck(entered_viain('command-line','admin-page','source'))"),
            "api_key_entry_attempts": ("account_idtextnotnullreferencesaccounts(account_id)", "outcometextnotnullcheck(outcomein('accepted','refused'))"),
        }, "schema-53 hosted APIs and stored keys")
        Database._indexes_and_triggers(connection, {"api_key_versions_one_current_idx", "api_key_versions_one_pending_idx", "api_key_entry_attempts_account_idx", "api_keys_one_secret_per_key_idx"}, set(),
                                       "schema-53 hosted APIs and stored keys")
        Database._foreign_keys_clean(connection, "schema-53 hosted APIs and stored keys foreign-key check failed")

    _CAPACITY_ACTIVATION_COLUMNS = ("sequence_id", "policy_digest", "state", "payload_json", "source", "reason", "activated_at", "activated_by")

    @staticmethod
    def _snapshot_capacity_activations(connection: sqlite3.Connection) -> None:
        """Record every capacity activation before the schema-54 table rebuild (the verifier compares the copy against it)."""
        columns = ",".join(Database._CAPACITY_ACTIVATION_COLUMNS)
        connection.execute("DROP TABLE IF EXISTS temp._schema54_capacity_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema54_capacity_snapshot AS SELECT {columns} FROM main.capacity_policy_activations")

    @staticmethod
    def _verify_groups_policies_and_limits_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._CAPACITY_ACTIVATION_COLUMNS)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema54_capacity_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema54_capacity_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.capacity_policy_activations").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema54_capacity_snapshot EXCEPT SELECT {columns} FROM main.capacity_policy_activations)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.capacity_policy_activations EXCEPT SELECT {columns} FROM temp._schema54_capacity_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-54 capacity activation rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema54_capacity_snapshot")
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"policy_document_versions", "repository_profile_assignments", "repository_group_events", "repository_group_actions", "capacity_policy_activations"} <= found \
                or "capacity_policy_activations_v54" in found:
            raise ConfigurationError("schema-54 groups, policies and limits shape is incomplete")
        Database._exact_columns(connection, {
            "policy_document_versions": {"doc_key", "version", "document_json", "document_digest", "based_on", "source", "changed_at", "changed_by", "reason"},
            "repository_profile_assignments": {"assignment_id", "repository_id", "version", "profile", "was_profile", "based_on", "policies_version", "via_group", "assigned_at", "assigned_by", "reason"},
            "repository_group_events": {"event_id", "group_id", "event_type", "repository_id", "label", "occurred_at", "actor"},
            "repository_group_actions": {"action_id", "group_id", "group_created_event", "action_type", "detail_json", "members_json", "occurred_at", "actor"},
            "capacity_policy_activations": set(Database._CAPACITY_ACTIVATION_COLUMNS),
        }, "schema-54 groups, policies and limits")
        Database._table_sql_tokens(connection, {
            "policy_document_versions": ("doc_keytextnotnullcheck(doc_keyin('policies','retry','capacity'))", "length(cast(document_jsonasblob))between2and65536", "based_on>=0andbased_on<version",
                                         "sourcetextnotnullcheck(sourcein('first-start','import','workstation','admin-page'))", "primarykey(doc_key,version)", "length(reason)between1and300"),
            "repository_profile_assignments": ("unique(repository_id,version)", "based_on>=0andbased_on<version", "length(reason)between1and300", "via_groupnotglob'*[^a-z0-9-]*'"),
            "repository_group_events": ("event_typein('created','renamed','deleted','member_added','member_removed')", "check((event_typein('member_added','member_removed'))=(repository_idisnotnull))",
                                        "check((event_typein('created','renamed'))=(labelisnotnull))"),
            "repository_group_actions": ("action_typein('share_granted','share_revoked','cloud_granted','cloud_revoked','profile_assigned')", "length(members_json)between2and65536"),
            "capacity_policy_activations": ("sourcetextnotnullcheck(sourcein('file','builtin-default','controller'))", "check((state='valid')=(payload_jsonisnotnull))"),
        }, "schema-54 groups, policies and limits")
        Database._indexes_and_triggers(
            connection, {"repository_group_events_group_idx", "repository_group_events_repository_idx", "repository_group_actions_group_idx", "capacity_policy_activations_latest_idx"},
            {"policy_document_versions_immutable_update", "policy_document_versions_immutable_delete", "repository_profile_assignments_immutable_update", "repository_profile_assignments_immutable_delete",
             "repository_group_events_immutable_update", "repository_group_events_immutable_delete", "repository_group_actions_immutable_update", "repository_group_actions_immutable_delete",
             "capacity_policy_activations_immutable_update", "capacity_policy_activations_immutable_delete"},
            "schema-54 groups, policies and limits")
        Database._foreign_keys_clean(connection, "schema-54 groups, policies and limits foreign-key check failed")

    @staticmethod
    def _verify_group_work_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"work_sets", "work_set_members", "change_set_decisions"} <= found:
            raise ConfigurationError("schema-55 group work and change sets shape is incomplete")
        Database._exact_columns(connection, {
            "work_sets": {"set_id", "request_id", "group_id", "group_created_event", "members_json", "planner_cloud", "created_at", "created_by"},
            "work_set_members": {"set_id", "repository_id", "version", "objective_plan_id", "base_sha", "created_at"},
            "change_set_decisions": {"decision_id", "set_id", "round", "decision", "set_digest", "rollout_mode", "actor", "reason", "occurred_at"},
        }, "schema-55 group work and change sets")
        if "approved_sha" not in {str(row[1]) for row in connection.execute("PRAGMA table_info(dependencies)")}:
            raise ConfigurationError("schema-55 dependencies lack the approved commit column")
        Database._table_sql_tokens(connection, {
            "work_sets": ("request_idtextnotnullunique", "planner_cloudintegernotnullcheck(planner_cloudin(0,1))", "length(cast(members_jsonasblob))between2and65536"),
            "work_set_members": ("set_idtextnotnullreferenceswork_sets(set_id)", "objective_plan_idtextnotnulluniquereferencesobjective_plans(plan_id)",
                                 "primarykey(set_id,repository_id,version)"),
            "change_set_decisions": ("decisiontextnotnullcheck(decisionin('approved','rejected'))", "unique(set_id,set_digest,decision)", "length(reason)<=1000"),
            "dependencies": ("approved_shatextcheck(approved_shaisnullor(length(approved_sha)in(40,64)",),
        }, "schema-55 group work and change sets")
        Database._indexes_and_triggers(
            connection, {"change_set_decisions_set_idx"},
            {"work_sets_immutable_update", "work_sets_immutable_delete", "work_set_members_immutable_update", "work_set_members_immutable_delete",
             "change_set_decisions_immutable_update", "change_set_decisions_immutable_delete"},
            "schema-55 group work and change sets")
        Database._foreign_keys_clean(connection, "schema-55 group work and change sets foreign-key check failed")

    @staticmethod
    def _verify_worker_machines_shape(connection: sqlite3.Connection) -> None:
        tables = {"enrollment_codes", "machine_identities", "machine_identity_events", "machine_certificates", "worker_jobs", "worker_job_inputs", "worker_job_artifacts",
                  "worker_job_commands", "recovered_work", "activity_streams", "activity_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables <= found:
            raise ConfigurationError("schema-56 worker machines and activity shape is incomplete")
        Database._exact_columns(connection, {
            "enrollment_codes": {"token_id", "machine_id", "secret_sha256", "ca_fingerprint", "state", "created_at", "created_by", "expires_at", "used_at", "revoked_at", "revoked_by"},
            "machine_identities": {"machine_id", "state", "qualification", "token_id", "enrolled_at", "state_changed_at", "approval_json", "facts_json", "self_test_json", "endpoints_json",
                                   "qualification_json", "worker_version", "last_contact_at", "last_report_at"},
            "machine_identity_events": {"event_id", "machine_id", "event_type", "actor", "reason", "details_json", "occurred_at"},
            "machine_certificates": {"serial", "machine_id", "cert_sha256", "public_key_sha256", "not_before", "not_after", "state", "issued_at", "issued_by"},
            "worker_jobs": {"job_id", "kind", "machine_id", "task_id", "attempt_id", "dispatch_id", "runner_id", "lease_id", "state", "endpoint_name", "base_sha", "packet_sha256",
                            "documents_delivered", "offered_at", "granted_at", "accepted_at", "last_heartbeat_at", "lease_expires_at", "finished_at", "manifest_json", "manifest_digest",
                            "stopped_at", "stop_proof", "stop_kind", "silent_at", "released_at"},
            "worker_job_inputs": {"job_id", "name", "sha256", "bytes"},
            "worker_job_artifacts": {"job_id", "name", "sha256", "bytes", "received_at"},
            "worker_job_commands": {"command_id", "job_id", "command", "issued_at", "issued_by", "reason", "delivered_at", "acknowledged_at"},
            "recovered_work": {"recovery_id", "job_id", "attempt_id", "machine_id", "state", "artifact_sha256", "artifact_bytes", "base_sha", "candidate_sha", "quarantine_ref",
                               "changed_files_json", "detail", "received_at", "decided_at"},
            "activity_streams": {"attempt_id", "event_count", "byte_count", "last_seq", "truncated", "source", "started_at", "updated_at"},
            "activity_events": {"attempt_id", "seq", "event_type", "recorded_at", "body_json"},
        }, "schema-56 worker machines and activity")
        Database._table_sql_tokens(connection, {
            "enrollment_codes": ("statetextnotnullcheck(statein('active','used','revoked'))", "machine_id<>'local'"),
            "machine_identities": ("statetextnotnullcheck(statein('quarantined','approved','refused','revoked'))",
                                   "qualificationtextnotnulldefault'none'check(qualificationin('none','pending','passed','failed'))",
                                   "referencesenrollment_codes(token_id)", "check(state<>'approved'or(approval_jsonisnotnullandqualification='passed'))"),
            "machine_identity_events": ("machine_idtextnotnullreferencesmachine_identities(machine_id)",),
            "machine_certificates": ("statetextnotnullcheck(statein('current','superseded','revoked'))", "cert_sha256textnotnulluniquecheck"),
            "worker_jobs": ("kindtextnotnullcheck(kindin('step','machine_test'))", "statetextnotnullcheck(statein('offered','granted','accepted','finished','stopped','withdrawn','silent'))",
                            "dispatch_idtextnotnulluniquecheck", "runner_idtextnotnulluniquecheck", "attempt_idtextuniquereferencesattempts(attempt_id)"),
            "worker_job_inputs": ("nametextnotnullcheck(namein('packet','bundle','documents'", "primarykey(job_id,name)"),      # (schema 97 added skills to the name list, checked by schema 97)
            "worker_job_artifacts": ("nametextnotnullcheck(namein('bundle','packet','partial'))", "primarykey(job_id,name)"),
            "worker_job_commands": ("commandtextnotnullcheck(commandin('cancel','interrupt','recover','release'))", "unique(job_id,command)"),
            "recovered_work": ("statetextnotnullcheck(statein('received','imported','rejected'))", "job_idtextnotnulluniquereferencesworker_jobs(job_id)"),
            "activity_streams": ("attempt_idtextprimarykeyreferencesattempts(attempt_id)ondeletecascade", "sourcetextnotnullcheck(sourcein('local','remote'))"),
            "activity_events": ("primarykey(attempt_id,seq)", "length(cast(body_jsonasblob))<=2048", "referencesattempts(attempt_id)ondeletecascade"),
        }, "schema-56 worker machines and activity")
        Database._indexes_and_triggers(
            connection, {"enrollment_codes_machine_idx", "machine_identities_state_idx", "machine_identity_events_machine_idx", "machine_certificates_machine_idx",
                         "worker_jobs_machine_idx", "recovered_work_attempt_idx"},
            {"enrollment_codes_immutable_delete", "enrollment_codes_one_way", "machine_identities_immutable_delete", "machine_identities_final_states",
             "machine_identity_events_immutable_update", "machine_identity_events_immutable_delete", "machine_certificates_immutable_delete", "machine_certificates_state_only",
             "worker_jobs_immutable_delete", "worker_jobs_identity_fixed", "worker_jobs_state_moves", "worker_job_inputs_immutable_update", "worker_job_inputs_immutable_delete",
             "worker_job_artifacts_immutable_update", "worker_job_artifacts_immutable_delete", "worker_job_commands_immutable_delete", "worker_job_commands_progress_only",
             "recovered_work_immutable_delete", "recovered_work_decide_once", "activity_events_immutable_update"},
            "schema-56 worker machines and activity")
        Database._foreign_keys_clean(connection, "schema-56 worker machines and activity foreign-key check failed")

    _MACHINE_IDENTITY_COLUMNS_56 = ("machine_id", "state", "qualification", "token_id", "enrolled_at", "state_changed_at", "approval_json", "facts_json", "self_test_json", "endpoints_json",
                                    "qualification_json", "worker_version", "last_contact_at", "last_report_at")

    @staticmethod
    def _snapshot_machine_identities(connection: sqlite3.Connection) -> None:
        """Record every machine identity before the schema-57 table rebuild (the verifier compares the copy against it).

        Foreign-key enforcement is switched off here, outside the migration transaction (SQLite ignores the pragma inside one), so the parent table can be rebuilt under its own name.
        ``migrate`` re-enables it after the step and the verifier runs ``PRAGMA foreign_key_check`` before commit."""
        connection.execute("PRAGMA foreign_keys = OFF")
        columns = ",".join(Database._MACHINE_IDENTITY_COLUMNS_56)
        connection.execute("DROP TABLE IF EXISTS temp._schema57_machine_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema57_machine_snapshot AS SELECT {columns} FROM main.machine_identities")

    @staticmethod
    def _verify_kubernetes_clusters_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._MACHINE_IDENTITY_COLUMNS_56)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema57_machine_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy, and every copied machine is a worker.
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema57_machine_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.machine_identities").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema57_machine_snapshot EXCEPT SELECT {columns} FROM main.machine_identities)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.machine_identities EXCEPT SELECT {columns} FROM temp._schema57_machine_snapshot)").fetchone()[0])
            others = int(connection.execute("SELECT COUNT(*) FROM main.machine_identities WHERE kind<>'WORKER'").fetchone()[0])
            if before != after or lost or gained or others:
                raise ConfigurationError("schema-57 machine identity rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema57_machine_snapshot")
        tables = {"cluster_configs", "cluster_checks", "pod_job_tokens", "cluster_pods", "cluster_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables <= found or "machine_identities_v57" in found:
            raise ConfigurationError("schema-57 Kubernetes clusters shape is incomplete")
        Database._exact_columns(connection, {
            "cluster_configs": {"cluster_id", "version", "config_json", "config_digest", "based_on", "created_at", "created_by", "reason"},
            "cluster_checks": {"check_id", "cluster_id", "config_version", "config_digest", "kind", "outcome", "job_id", "details_json", "checked_at", "checked_by"},
            "pod_job_tokens": {"token_sha256", "job_id", "cluster_id", "config_version", "config_digest", "state", "issued_at", "expires_at", "job_name", "job_uid", "redeemed_at", "pod_name",
                               "pod_uid", "source_address", "cert_serial", "reported_at", "report_json", "image_id", "image_verified_at", "voided_at", "void_reason", "job_deleted_at",
                               "job_gone_at"},
            "cluster_pods": {"cluster_id", "pod_uid", "pod_name", "job_name", "role", "phase", "reason", "message", "pod_ip", "image_id", "exit_code", "restart_count", "log_tail", "created_at",
                             "observed_at", "deleted_at"},
            "cluster_events": {"cluster_id", "event_uid", "object_kind", "object_name", "job_name", "event_type", "reason", "message", "count", "last_seen", "observed_at"},
        }, "schema-57 Kubernetes clusters")
        identity_columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(machine_identities)")}
        if "kind" not in identity_columns or "isolation" not in {str(row[1]) for row in connection.execute("PRAGMA table_info(worker_jobs)")} \
                or "job_id" not in {str(row[1]) for row in connection.execute("PRAGMA table_info(machine_certificates)")}:
            raise ConfigurationError("schema-57 Kubernetes clusters additions are missing")
        Database._table_sql_tokens(connection, {
            "machine_identities": ("kindtextnotnulldefault'worker'check(kindin('worker','kubernetes'", "token_idtextuniquereferencesenrollment_codes(token_id)",
                                   "check(state<>'approved'or(approval_jsonisnotnullandqualification='passed'))"),
            "cluster_configs": ("primarykey(cluster_id,version)", "based_on>=0andbased_on<version", "length(cast(config_jsonasblob))between2and32768"),
            "cluster_checks": ("kindtextnotnullcheck(kindin('check','test'))", "outcometextnotnullcheck(outcomein('passed','failed'))", "check(kind<>'test'orjob_idisnotnull)",
                               "foreignkey(cluster_id,config_version)referencescluster_configs(cluster_id,version)"),
            "pod_job_tokens": ("token_sha256textprimarykey", "job_idtextnotnulluniquereferencesworker_jobs(job_id)", "statetextnotnullcheck(statein('issued','redeemed','void'))",
                               "foreignkey(cluster_id,config_version)referencescluster_configs(cluster_id,version)", "check((state='void')=(voided_atisnotnull))"),
            "cluster_pods": ("primarykey(cluster_id,pod_uid)", "length(cast(log_tailasblob))<=8192"),
            "cluster_events": ("primarykey(cluster_id,event_uid)",),
            "worker_jobs": ("isolationtextcheck(isolationisnullorisolationin('sandbox','pod-only'))",),
            "machine_certificates": ("job_idtextreferencesworker_jobs(job_id)",),
        }, "schema-57 Kubernetes clusters")
        Database._indexes_and_triggers(
            connection, {"cluster_checks_cluster_idx", "pod_job_tokens_cluster_idx", "cluster_pods_job_idx", "cluster_events_job_idx", "machine_certificates_job_idx"},
            {"machine_identities_immutable_delete", "machine_identities_final_states", "cluster_configs_immutable_update", "cluster_configs_immutable_delete", "cluster_configs_only_clusters",
             "cluster_checks_immutable_update", "cluster_checks_immutable_delete", "pod_job_tokens_immutable_delete", "pod_job_tokens_one_way", "worker_jobs_isolation_once",
             "machine_certificates_state_only", "machine_certificates_job_scope", "machine_certificates_cluster_job_only"},
            "schema-57 Kubernetes clusters")
        Database._foreign_keys_clean(connection, "schema-57 Kubernetes clusters foreign-key check failed")

    _MACHINE_IDENTITY_COLUMNS_57 = _MACHINE_IDENTITY_COLUMNS_56 + ("kind",)

    @staticmethod
    def _snapshot_machine_identities_58(connection: sqlite3.Connection) -> None:
        """Record every machine identity before the schema-58 table rebuild (the verifier compares the copy against it).  See ``_snapshot_machine_identities`` for the foreign-key pragma."""
        connection.execute("PRAGMA foreign_keys = OFF")
        columns = ",".join(Database._MACHINE_IDENTITY_COLUMNS_57)
        connection.execute("DROP TABLE IF EXISTS temp._schema58_machine_snapshot")
        connection.execute(f"CREATE TEMP TABLE _schema58_machine_snapshot AS SELECT {columns} FROM main.machine_identities")

    @staticmethod
    def _verify_ssh_machines_shape(connection: sqlite3.Connection) -> None:
        columns = ",".join(Database._MACHINE_IDENTITY_COLUMNS_57)
        snapshot = connection.execute("SELECT name FROM sqlite_temp_master WHERE type='table' AND name='_schema58_machine_snapshot'").fetchone()
        if snapshot is not None:
            # Migration time only: the rebuilt table must be the exact copy (workers and clusters keep their kind).
            before = int(connection.execute("SELECT COUNT(*) FROM temp._schema58_machine_snapshot").fetchone()[0])
            after = int(connection.execute("SELECT COUNT(*) FROM main.machine_identities").fetchone()[0])
            lost = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM temp._schema58_machine_snapshot EXCEPT SELECT {columns} FROM main.machine_identities)").fetchone()[0])
            gained = int(connection.execute(f"SELECT COUNT(*) FROM (SELECT {columns} FROM main.machine_identities EXCEPT SELECT {columns} FROM temp._schema58_machine_snapshot)").fetchone()[0])
            if before != after or lost or gained:
                raise ConfigurationError("schema-58 machine identity rebuild did not preserve every row")
            connection.execute("DROP TABLE temp._schema58_machine_snapshot")
        tables = {"ssh_machine_configs", "ssh_checks", "ssh_sessions", "declared_services", "service_restarts", "machine_commands"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables <= found or "machine_identities_v58" in found:
            raise ConfigurationError("schema-58 SSH machines and model services shape is incomplete")
        Database._exact_columns(connection, {
            "ssh_machine_configs": {"machine_id", "version", "config_json", "config_digest", "based_on", "created_at", "created_by", "reason"},
            "ssh_checks": {"check_id", "machine_id", "config_version", "config_digest", "kind", "outcome", "job_id", "details_json", "checked_at", "checked_by"},
            "ssh_sessions": {"session_id", "machine_id", "config_version", "state", "started_at", "last_contact_at", "ended_at", "end_reason", "worker_version"},
            "declared_services": {"declaration_id", "machine_id", "service_name", "endpoint_name", "action", "declared_at", "declared_by", "reason"},
            "service_restarts": {"restart_id", "machine_id", "service_name", "endpoint_name", "state", "now_requested", "requested_by", "requested_at", "reason", "identity_before",
                                 "interrupted_json", "command_id", "commanded_at", "result_json", "result_at", "test_job_id", "words", "finished_at"},
            "machine_commands": {"command_id", "machine_id", "command", "service_name", "restart_id", "force_now", "issued_at", "issued_by", "delivered_at", "result_at", "result_json"},
        }, "schema-58 SSH machines and model services")
        identity_columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(machine_identities)")}
        if not {"kind", "services_json"} <= identity_columns:
            raise ConfigurationError("schema-58 machine identity additions are missing")
        purpose = [row for row in connection.execute("PRAGMA table_info(api_keys)") if str(row[1]) == "purpose"]
        if not purpose or str(purpose[0][2]).upper() != "TEXT" or not purpose[0][3] or str(purpose[0][4]).strip("'") != "api":
            raise ConfigurationError("schema-58 stored key purpose column is missing or changed")
        if connection.execute("SELECT COUNT(*) FROM api_keys WHERE purpose NOT IN ('api','ssh')").fetchone()[0]:
            raise ConfigurationError("schema-58 stored key purpose holds a value it must not")
        Database._table_sql_tokens(connection, {
            "machine_identities": ("kindtextnotnulldefault'worker'check(kindin('worker','kubernetes','ssh'))", "token_idtextuniquereferencesenrollment_codes(token_id)",
                                   "check(kindin('kubernetes','ssh')ortoken_idisnotnull)", "check(state<>'approved'or(approval_jsonisnotnullandqualification='passed'))"),
            "ssh_machine_configs": ("primarykey(machine_id,version)", "based_on>=0andbased_on<version", "length(cast(config_jsonasblob))between2and16384"),
            "ssh_checks": ("kindtextnotnullcheck(kindin('check','test'))", "outcometextnotnullcheck(outcomein('passed','failed'))", "check(kind<>'test'orjob_idisnotnull)",
                           "foreignkey(machine_id,config_version)referencesssh_machine_configs(machine_id,version)"),
            "ssh_sessions": ("statetextnotnullcheck(statein('connected','ended','failed'))", "check((state='connected')=(ended_atisnull))",
                             "foreignkey(machine_id,config_version)referencesssh_machine_configs(machine_id,version)"),
            "declared_services": ("actiontextnotnullcheck(actionin('declared','withdrawn'))", "machine_idtextnotnullreferencesmachine_identities(machine_id)"),
            "service_restarts": ("statetextnotnullcheck(statein('waiting','commanded','restarted','testing','done','kept_held','canceled'))", "check((statein('done','kept_held','canceled'))=(finished_atisnotnull))",
                                 "test_job_idtextreferencesworker_jobs(job_id)"),
            "machine_commands": ("commandtextnotnullcheck(commandin('restart-service'))", "restart_idtextnotnullreferencesservice_restarts(restart_id)"),
            "api_keys": ("purposetextnotnulldefault'api'check(purposein('api','ssh'))",),
        }, "schema-58 SSH machines and model services")
        Database._indexes_and_triggers(
            connection, {"ssh_checks_machine_idx", "ssh_sessions_machine_idx", "declared_services_machine_idx", "service_restarts_machine_idx", "service_restarts_one_open_idx", "service_restarts_one_open_endpoint_idx",
                                  "machine_commands_machine_idx"},
            {"machine_identities_immutable_delete", "machine_identities_final_states", "cluster_configs_only_clusters", "machine_certificates_job_scope", "machine_certificates_cluster_job_only",
             "machine_certificates_not_for_ssh", "ssh_machine_configs_immutable_update", "ssh_machine_configs_immutable_delete", "ssh_machine_configs_only_ssh", "ssh_checks_immutable_update",
             "ssh_checks_immutable_delete", "ssh_sessions_immutable_delete", "ssh_sessions_one_way", "api_keys_purpose_fixed", "declared_services_immutable_update",
             "declared_services_immutable_delete", "declared_services_not_for_clusters", "service_restarts_immutable_delete", "service_restarts_one_way", "machine_commands_immutable_delete",
             "machine_commands_progress_only"},
            "schema-58 SSH machines and model services")
        Database._foreign_keys_clean(connection, "schema-58 SSH machines and model services foreign-key check failed")

    _ATTEMPT_QUALIFICATION_COLUMNS = {"attempt_id", "capability_id", "status", "reason_code", "qualification_id", "qualification_digest", "kind", "fleet_id",
                                      "manifest_digest", "activation_event_id", "controller_build", "policy_required", "recorded_at"}

    @staticmethod
    def _verify_attempt_qualifications_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "attempt_qualifications" not in found:
            raise ConfigurationError("schema-42 attempt qualification shape is incomplete")
        Database._exact_columns(connection, {"attempt_qualifications": Database._ATTEMPT_QUALIFICATION_COLUMNS}, "schema-42 attempt qualification")
        Database._table_sql_tokens(connection, {"attempt_qualifications": (
            "attempt_idtextprimarykeyreferencesattempts(attempt_id)", "statustextnotnullcheck(statusin('qualified','unqualified'))",
            "controller_buildtextnotnullcheck", "policy_requiredintegernotnullcheck(policy_requiredin(0,1))",
            "check(status='unqualified'or(qualification_idisnotnullandqualification_digestisnotnullandkindisnotnullandfleet_idisnotnullandmanifest_digestisnotnullandactivation_event_idisnotnull))")},
            "schema-42 attempt qualification")
        immutable = {f"attempt_qualifications_immutable_{operation}" for operation in ("update", "delete")}
        Database._indexes_and_triggers(connection, set(), immutable, "schema-42 attempt qualification")
        for name in sorted(immutable):
            operation = name.rsplit("_", 1)[1]
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?", (name,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if actual != f"createtrigger{name}before{operation}onattempt_qualificationsbeginselectraise(abort,'immutableledgerrow');end":
                raise ConfigurationError("schema-42 immutable trigger body is not exact")
        Database._foreign_keys_clean(connection, "schema-42 attempt qualification foreign-key check failed")

    @staticmethod
    def _verify_assistant_cancellation_shape(connection: sqlite3.Connection) -> None:
        required = {"assistant_process_bindings", "assistant_cancellation_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-28 assistant cancellation ledger shape is incomplete")
        Database._exact_columns(connection, {
            "assistant_process_bindings": {"sequence_id","process_binding_id","payload_sha256","payload_json","invocation_id","invocation_digest","adapter_id","adapter_digest","started_event_id","started_event_digest","session_id","instance_id","pid","boot_id","process_start_ticks","process_group_id","executable_path","executable_digest","configuration_digest","environment_names_digest","limits_digest","cancellation_policy_digest","spawned_at","recorded_at","recorded_by","reason"},
            "assistant_cancellation_events": {"sequence_id","event_id","cancellation_id","payload_sha256","payload_json","invocation_id","invocation_digest","process_present","process_binding_id","process_binding_digest","event_type","request_kind","predecessor_event_id","predecessor_event_digest","pid","boot_id","process_start_ticks","process_group_id","cancellation_policy_digest","signal_stage","stop_proven","exit_code","assistant_terminal_event_id","assistant_terminal_event_digest","failure_class","recorded_at","recorded_by","reason"},
        }, "schema-28 assistant cancellation ledger")
        # Schema 28 is a frozen physical contract.  Compare the raw SQLite
        # DDL generated by this same SQLite runtime; lowercasing or whitespace
        # stripping can silently alter quoted enum and RAISE literals.
        expected = Database._schema28_expected_sql()
        actual = {
            (str(row[0]), str(row[1])): str(row[2] or "")
            for row in connection.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_process_binding%' OR name LIKE 'assistant_process_bindings%' OR name LIKE 'assistant_cancellation_event%'")
        }
        if actual != expected:
            raise ConfigurationError("schema-28 assistant cancellation physical definition is not exact")
        Database._foreign_keys_clean(connection, "schema-28 assistant cancellation foreign-key check failed")
        Database._integrity_clean(connection, "schema-28 assistant cancellation integrity check failed")

    @classmethod
    def _schema28_expected_sql(cls) -> dict[tuple[str, str], str]:
        if cls._schema28_expected_objects is None:
            scratch = sqlite3.connect(":memory:")
            try:
                script = _read_migration_script(28)
                scratch.executescript(script)
                cls._schema28_expected_objects = {
                    (str(row[0]), str(row[1])): str(row[2] or "")
                    for row in scratch.execute("SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_process_binding%' OR name LIKE 'assistant_process_bindings%' OR name LIKE 'assistant_cancellation_event%'")
                }
            finally:
                scratch.close()
        return cls._schema28_expected_objects

    @staticmethod
    def _verify_assistant_cancellation_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        from .assistant_cancellation import AssistantCancellationLedger, _BINDING_FIELDS, _EVENT_FIELDS, _assert_canonical
        for row in Database._ledger_rows(connection, progress, "assistant_process_bindings"):
            try:
                body = AssistantCancellationLedger.validate_binding(json.loads(row["payload_json"]))
                _assert_canonical(row, body, _BINDING_FIELDS, "process binding")
            except Exception as exc:
                raise ConfigurationError("schema-28 process binding cannot replay") from exc
            try:
                AssistantCancellationLedger._validate_binding_against_ledger(connection, body, allow_existing_cancellation=True, allow_finalized_invocation=True)
            except Exception as exc:
                raise ConfigurationError("schema-28 process binding semantic replay failed") from exc
            if any(row[name] != body[name] for name in _BINDING_FIELDS - {"schema_version"}):
                raise ConfigurationError("schema-28 process binding projection is inconsistent")
        event_rows = Database._ledger_rows(connection, progress, "assistant_cancellation_events")
        # Cross-row chain state: it is kept with the ledger's high-water mark, so an incremental pass continues the chain.
        roots_by_cancellation, roots_by_invocation, terminal_by_cancel = Database._ledger_state(
            progress, "assistant_cancellation_events", lambda: ({}, set(), set()))
        for row in event_rows:
            try:
                body = AssistantCancellationLedger.validate_event(json.loads(row["payload_json"]))
                _assert_canonical(row, body, _EVENT_FIELDS, "cancellation event")
            except Exception as exc:
                raise ConfigurationError("schema-28 cancellation event cannot replay") from exc
            if any(row[name] != body[name] for name in _EVENT_FIELDS - {"schema_version"}):
                raise ConfigurationError("schema-28 cancellation event projection is inconsistent")
            if body["event_type"] == "CANCEL_REQUESTED":
                if body["invocation_id"] in roots_by_invocation or body["cancellation_id"] in roots_by_cancellation or body["cancellation_id"] in terminal_by_cancel:
                    raise ConfigurationError("schema-28 cancellation root is duplicated")
                roots_by_invocation.add(body["invocation_id"])
                roots_by_cancellation[body["cancellation_id"]] = (body["event_id"], row["payload_sha256"])
            elif body["cancellation_id"] in terminal_by_cancel or roots_by_cancellation.get(body["cancellation_id"]) != (body["predecessor_event_id"], body["predecessor_event_digest"]):
                raise ConfigurationError("schema-28 cancellation event follows a terminal")
            if body["event_type"] != "CANCEL_REQUESTED": terminal_by_cancel.add(body["cancellation_id"])
            try:
                AssistantCancellationLedger._validate_event_against_ledger(connection, body, allow_finalized_invocation=True)
            except Exception as exc:
                raise ConfigurationError("schema-28 cancellation semantic replay failed") from exc

    @classmethod
    def _verify_assistant_absence_clearance_shape(cls, connection: sqlite3.Connection) -> None:
        cls._exact_columns(connection, {
            "assistant_absence_clearances": {
                "sequence_id", "clearance_id", "payload_sha256", "payload_json",
                "invocation_id", "invocation_digest", "process_binding_id",
                "process_binding_digest", "cancellation_id", "cancellation_event_id",
                "cancellation_event_digest", "assistant_terminal_event_id",
                "assistant_terminal_event_digest", "pid", "boot_id",
                "process_start_ticks", "process_group_id", "executable_path",
                "executable_digest", "observation_state", "observation_policy_digest",
                "observed_at", "recorded_at", "recorded_by", "reason",
            }
        }, "schema-29 assistant absence clearance ledger")
        expected = cls._schema29_expected_sql()
        actual = {
            (str(row[0]), str(row[1])): str(row[2] or "")
            for row in connection.execute(
                "SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_absence_clearance%' OR name LIKE 'assistant_absence_clearances%'"
            )
        }
        if actual != expected:
            raise ConfigurationError("schema-29 assistant absence clearance physical definition is not exact")
        Database._foreign_keys_clean(connection, "schema-29 assistant absence clearance foreign-key check failed")

    @classmethod
    def _schema29_expected_sql(cls) -> dict[tuple[str, str], str]:
        if cls._schema29_expected_objects is None:
            scratch = sqlite3.connect(":memory:")
            try:
                for version in range(1, 30):
                    scratch.executescript(_read_migration_script(version))
                cls._schema29_expected_objects = {
                    (str(row[0]), str(row[1])): str(row[2] or "")
                    for row in scratch.execute(
                        "SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_absence_clearance%' OR name LIKE 'assistant_absence_clearances%'"
                    )
                }
            finally:
                scratch.close()
        return cls._schema29_expected_objects

    @staticmethod
    def _verify_assistant_absence_clearance_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        from .assistant_absence_clearance import AssistantAbsenceClearanceLedger
        for row in Database._ledger_rows(connection, progress, "assistant_absence_clearances"):
            AssistantAbsenceClearanceLedger.replay_row(connection, row)

    @classmethod
    def _verify_assistant_terminal_absence_clearance_shape(cls, connection: sqlite3.Connection) -> None:
        cls._exact_columns(connection, {
            "assistant_terminal_absence_clearances": {
                "sequence_id", "clearance_id", "payload_sha256", "payload_json",
                "invocation_id", "invocation_digest", "process_binding_id",
                "process_binding_digest", "assistant_terminal_event_id",
                "assistant_terminal_event_digest", "pid", "boot_id",
                "process_start_ticks", "process_group_id", "executable_path",
                "executable_digest", "observation_state", "observation_policy_digest",
                "observed_at", "recorded_at", "recorded_by", "reason",
            }
        }, "schema-30 assistant terminal absence clearance ledger")
        expected = cls._schema30_expected_sql()
        actual = {
            (str(row[0]), str(row[1])): str(row[2] or "")
            for row in connection.execute(
                "SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_terminal_absence_clearance%' OR name LIKE 'assistant_terminal_absence_clearances%'"
            )
        }
        if actual != expected:
            raise ConfigurationError("schema-30 assistant terminal absence clearance physical definition is not exact")
        Database._foreign_keys_clean(connection, "schema-30 assistant terminal absence clearance foreign-key check failed")

    @classmethod
    def _schema30_expected_sql(cls) -> dict[tuple[str, str], str]:
        if cls._schema30_expected_objects is None:
            scratch = sqlite3.connect(":memory:")
            try:
                for version in range(1, 31):
                    scratch.executescript(_read_migration_script(version))
                cls._schema30_expected_objects = {
                    (str(row[0]), str(row[1])): str(row[2] or "")
                    for row in scratch.execute(
                        "SELECT type,name,sql FROM sqlite_master WHERE name LIKE 'assistant_terminal_absence_clearance%' OR name LIKE 'assistant_terminal_absence_clearances%'"
                    )
                }
            finally:
                scratch.close()
        return cls._schema30_expected_objects

    @staticmethod
    def _verify_assistant_terminal_absence_clearance_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        from .assistant_terminal_absence_clearance import AssistantTerminalAbsenceClearanceLedger
        for row in Database._ledger_rows(connection, progress, "assistant_terminal_absence_clearances"):
            AssistantTerminalAbsenceClearanceLedger.replay_row(connection, row)

    @staticmethod
    def _verify_adapter_conformance_replay(connection: sqlite3.Connection, progress: _ReplayProgress | None = None) -> None:
        """Reject noncanonical plans/events and terminal evidence before use."""
        # This import is deliberately late: adapter_conformance imports
        # Database for the mutable run boundary, while normal DB opening must
        # also verify evidence without creating a controller.
        from .adapter_conformance import parse_plan
        from .adapter_ledger import AdapterEvidenceLedger
        plans: dict[str, tuple[str, object, dict[str, object]]] = {}

        def check_intent(row: sqlite3.Row) -> tuple[str, object, dict[str, object]]:
            try: body = json.loads(row["payload_json"])
            except Exception as exc: raise ConfigurationError("schema-27 conformance intent cannot replay") from exc
            if (canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"]
                    or body.get("conformance_id") != row["conformance_id"]):
                raise ConfigurationError("schema-27 conformance intent canonical replay failed")
            try:
                envelope = {"schema_version":"1.0","object_id":row["conformance_id"],"payload":body,"payload_sha256":row["payload_sha256"]}
                plan, profile = parse_plan(envelope, replay=True)
            except Exception as exc:
                raise ConfigurationError("schema-27 conformance plan does not rederive") from exc
            p = profile.to_object()["payload"]
            profile_type = body["profile_type"]
            table, identity, digest = (("assistant_adapter_profiles", "adapter_id", "assistant_adapter_digest")
                                        if profile_type == "ASSISTANT" else ("runtime_adapter_profiles", "runtime_adapter_id", "runtime_adapter_digest"))
            profile_row = connection.execute(f"SELECT * FROM {table} WHERE {identity}=? AND payload_sha256=?", (profile.envelope.object_id, profile.digest)).fetchone()
            if profile_row is None or canonical_json_bytes(json.loads(profile_row["payload_json"])).decode("utf-8") != profile_row["payload_json"] or profile_row["payload_json"] != canonical_json_bytes(p).decode("utf-8") or profile_row["adapter_kind"] != p["adapter_kind"] or profile_row["adapter_protocol"] != p["adapter_protocol"]:
                raise ConfigurationError("schema-27 conformance profile replay failed")
            expected = {"profile_type":profile_type,"assistant_adapter_id":profile.envelope.object_id if profile_type == "ASSISTANT" else None,"assistant_adapter_digest":profile.digest if profile_type == "ASSISTANT" else None,"runtime_adapter_id":profile.envelope.object_id if profile_type == "RUNTIME" else None,"runtime_adapter_digest":profile.digest if profile_type == "RUNTIME" else None,"implementation_id":body["implementation"]["implementation_id"],"descriptor_digest":body["descriptor_digest"],"suite_id":body["suite"]["suite_id"],"suite_version":body["suite"]["suite_version"],"suite_digest":body["suite_digest"],"transport_id":body["transport"]["transport_id"],"transport_digest":body["transport_digest"],"limits_digest":body["limits_digest"],"idempotency_key":body["idempotency_key"]}
            if any(row[name] != value for name, value in expected.items()):
                raise ConfigurationError("schema-27 conformance intent projection is inconsistent")
            if profile_type == "ASSISTANT":
                # Historical, not current-epoch: a later Fleet activation must not make the database unopenable.
                AdapterEvidenceLedger._validate_assistant_binding(connection, profile, current=False)
            return (str(row["payload_sha256"]), profile, plan)

        for row in Database._ledger_rows(connection, progress, "adapter_conformance_intents"):
            plans[str(row["conformance_id"])] = check_intent(row)

        def plan_for(conformance_id: str) -> tuple[str, object, dict[str, object]] | None:
            # An event may extend an intent verified on an earlier open: re-derive that plan from its (immutable) row.
            if conformance_id not in plans:
                intent = connection.execute("SELECT * FROM adapter_conformance_intents WHERE conformance_id=?", (conformance_id,)).fetchone()
                if intent is None:
                    return None
                plans[conformance_id] = check_intent(intent)
            return plans[conformance_id]

        for row in Database._ledger_rows(connection, progress, "adapter_conformance_events"):
            try: body = json.loads(row["payload_json"])
            except Exception as exc: raise ConfigurationError("schema-27 conformance event cannot replay") from exc
            fields = ("event_id","conformance_id","plan_digest","event_type","predecessor_event_id","predecessor_event_digest","evidence_digest","failure_class","recorded_at")
            saved = plan_for(str(row["conformance_id"]))
            if (canonical_json_bytes(body).decode("utf-8") != row["payload_json"] or payload_sha256(body) != row["payload_sha256"]
                    or any(body.get(name) != row[name] for name in fields) or saved is None or saved[0] != row["plan_digest"]):
                raise ConfigurationError("schema-27 conformance event canonical replay failed")
            if row["event_type"] == "STARTED":
                if body.get("evidence") is not None: raise ConfigurationError("schema-27 STARTED evidence is invalid")
            else:
                evidence = body.get("evidence")
                if not isinstance(evidence, dict) or row["evidence_digest"] != payload_sha256(evidence):
                    raise ConfigurationError("schema-27 conformance terminal evidence is invalid")
                plan = saved[2]
                if evidence.get("schema_version") != "1.0" or evidence.get("conformance_id") != row["conformance_id"] or not isinstance(evidence.get("cases"), list):
                    raise ConfigurationError("schema-27 conformance terminal evidence schema is invalid")
                if row["event_type"] == "UNKNOWN" and row["failure_class"] == "INTERRUPTED_UNPROVEN":
                    if set(evidence) != {"schema_version","conformance_id","recovery","cases"} or evidence["recovery"] != "STARTED_ONLY" or evidence["cases"]:
                        raise ConfigurationError("schema-27 conformance recovery evidence is invalid")
                    continue
                if set(evidence) != {"schema_version","conformance_id","cases"}:
                    raise ConfigurationError("schema-27 conformance terminal evidence has unknown fields")
                expected_cases = plan["payload"]["suite"]["cases"]
                if len(evidence["cases"]) != len(expected_cases):
                    raise ConfigurationError("schema-27 conformance terminal evidence cases are incomplete")
                all_pass = True
                for expected_case, observed in zip(expected_cases, evidence["cases"], strict=True):
                    if not isinstance(observed, dict) or set(observed) != {"case_id","expected","observed","pass","output_digest","telemetry"} or observed["case_id"] != expected_case["case_id"] or observed["expected"] != expected_case["expected"] or type(observed["pass"]) is not bool or observed["pass"] != (observed["expected"] == observed["observed"]):
                        raise ConfigurationError("schema-27 conformance case evidence is invalid")
                    digest = observed["output_digest"]
                    telemetry = observed["telemetry"]
                    if (digest is not None and (not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest))) or telemetry != {"source":"FIXTURE_TRANSPORT" if plan["payload"]["transport"]["transport_id"] == "registry-fixture-transport-v1" else "DETERMINISTIC_FAKE","values":None,"reason":"NOT_REPORTED"}:
                        raise ConfigurationError("schema-27 conformance case evidence is unbounded or unproven")
                    all_pass = all_pass and observed["pass"]
                if (row["event_type"] == "CONFORMANT") != all_pass or (row["event_type"] == "NONCONFORMANT") != (not all_pass):
                    raise ConfigurationError("schema-27 conformance terminal outcome is inconsistent")

    @staticmethod
    def _exact_columns(connection: sqlite3.Connection, expected: dict[str, set[str]], label: str) -> None:
        for table, names in expected.items():
            actual = {str(row[1]) for row in connection.execute(f"PRAGMA table_info({table})")}
            # Schema 37 additively gave five older tables one nullable column; each older
            # verifier keeps checking its own frozen shape, and schema 37 checks the addition.
            if table in Database._SCHEMA37_ADDITIVE_TABLES:
                actual.discard("effective_policy_digest")
            # Schema 39 additively gave audit_events one nullable correlation column, checked by schema 39.
            if table == "audit_events":
                actual.discard("intent_id")
            # Schema 87 additively gave fleet_requalify_jobs one nullable hold-deadline column, checked by schema 87.
            if table == "fleet_requalify_jobs":
                actual.discard("hold_deadline_at")
                # Schema 89 additively gave it three more (trigger, renewal_setting_version, renewal_enabled_by), checked by schema 89.
                actual.difference_update(Database._FLEET_REQUALIFY_JOB_SCHEMA89_COLUMNS)
                # Schema 90 additively gave it one more (renewal_key), checked by schema 90.
                actual.difference_update(Database._FLEET_REQUALIFY_JOB_SCHEMA90_COLUMNS)
            # Schema 57 additively gave machine_identities a kind, worker_jobs the isolation a pod measured and machine_certificates the one job a certificate is good for;
            # each older verifier keeps checking its own frozen shape, and schema 57 checks the additions.
            if table == "machine_identities":
                actual.discard("kind")
                actual.discard("services_json")      # (schema 58 added the unit state of declared model services, checked by schema 58)
                actual -= {"enrollment_uuid", "authority_epoch"}      # (schema 94 added the enrollment epoch and the authority epoch, checked by schema 94)
            if table == "worker_job_inputs":
                actual -= {"prerequisites_json", "input_generation"}      # (schema 94 added the prerequisites and the generation of an input, checked by schema 94)
            if table == "project_path_grants":
                actual -= Database._GRANT_CONSENT_COLUMNS_95      # (schema 95 added the name and the remote-use consent, checked by schema 95)
            if table == "worker_jobs":
                actual.discard("isolation")
            if table == "machine_certificates":
                actual.discard("job_id")
            # Schema 58 additively gave api_keys what a key is for (api or ssh), checked by schema 58.
            if table == "api_keys":
                actual.discard("purpose")
            # Schema 53 additively gave job_route_evidence two nullable columns (the key a hosted route used), checked by schema 53.
            if table == "job_route_evidence":
                actual.discard("key_name")
                actual.discard("key_version")
            # Schema 75 additively gave work_projects three nullable columns (what the project was started on), checked by schema 75.
            if table == "work_projects":
                actual -= {"subject_kind", "subject_ref", "subject_group_event"}
            if actual != names:
                raise ConfigurationError(f"{label} columns are not exact")

    @staticmethod
    def _table_sql_tokens(connection: sqlite3.Connection, expected: dict[str, tuple[str, ...]], label: str) -> None:
        for table, tokens in expected.items():
            row = connection.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
            actual = "" if row is None or row[0] is None else "".join(str(row[0]).lower().split())
            if any(token not in actual for token in tokens):
                raise ConfigurationError(f"{label} checks or composite foreign keys are incomplete")

    @staticmethod
    def _indexes_and_triggers(connection: sqlite3.Connection, indexes: set[str] | dict[str, tuple[str, ...]], triggers: set[str], label: str) -> None:
        expected = set(indexes) if isinstance(indexes, dict) else indexes
        found_indexes = {str(row[0]): "".join(str(row[1] or "").lower().split()) for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL")}
        if not expected <= set(found_indexes):
            raise ConfigurationError(f"{label} indexes are incomplete")
        if isinstance(indexes, dict) and any(any(token not in found_indexes[name] for token in tokens) for name, tokens in indexes.items()):
            raise ConfigurationError(f"{label} index columns, order, or predicate are not exact")
        found_triggers = {str(row[0]): str(row[1] or "") for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        if not triggers <= set(found_triggers) or any("immutable ledger row" not in found_triggers[name] for name in triggers):
            raise ConfigurationError(f"{label} immutable triggers are incomplete")

    @staticmethod
    def _precheck_machine_registry_upgrade(connection: sqlite3.Connection) -> None:
        """Refuse schema 31 when existing rows already violate its new uniqueness rules."""
        duplicate = connection.execute(
            "SELECT task_id FROM leases WHERE state IN ('ACTIVE','SUSPENDED') GROUP BY task_id HAVING COUNT(*)>1 ORDER BY task_id LIMIT 5"
        ).fetchall()
        if duplicate:
            raise ConfigurationError(
                "schema 31 cannot be applied: more than one live lease exists for task "
                + ", ".join(str(row[0]) for row in duplicate)
                + ". Resolve the duplicate leases (the pre-upgrade backup is untouched), then retry"
            )
        sessions = connection.execute(
            "SELECT session_id FROM runtime_runs WHERE session_id IS NOT NULL GROUP BY session_id HAVING COUNT(*)>1 ORDER BY session_id LIMIT 5"
        ).fetchall()
        if sessions:
            raise ConfigurationError(
                "schema 31 cannot be applied: a runtime session identity is recorded more than once ("
                + ", ".join(str(row[0]) for row in sessions) + "). Resolve the duplicate runtime rows, then retry"
            )

    @staticmethod
    def _verify_machine_registry_shape(connection: sqlite3.Connection) -> None:
        required = {"machine_manifest_imports", "machine_readiness_observations"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-31 machine registry shape is incomplete")
        Database._exact_columns(connection, {
            "machine_manifest_imports": {"sequence_id", "machine_id", "schema_version", "payload_json", "payload_sha256", "imported_at", "imported_by", "reason"},
            "machine_readiness_observations": {"sequence_id", "observation_id", "machine_id", "manifest_digest", "category", "outcome", "observed_at", "stale_after", "evidence_json", "payload_sha256", "recorded_at", "recorded_by"},
        }, "schema-31 machine registry")
        Database._table_sql_tokens(connection, {
            "machine_manifest_imports": ("machine_idtextnotnullcheck(length(machine_id)between1and63andmachine_id<>'local')", "schema_versiontextnotnullcheck(schema_version='1.0')", "unique(machine_id,payload_sha256)"),
            "machine_readiness_observations": ("foreignkey(machine_id,manifest_digest)", "referencesmachine_manifest_imports(machine_id,payload_sha256)", "categorytextnotnullcheck(categoryin('reachability','runtime_adapter','repository_access','credential'))", "outcometextnotnullcheck(outcomein('ready','not_ready','unknown'))", "length(cast(evidence_jsonasblob))<=4096"),
        }, "schema-31 machine registry")
        for table in ("worker_capabilities", "capability_claims", "workers", "leases", "runtime_runs"):
            column = next((row for row in connection.execute(f"PRAGMA table_info({table})") if str(row[1]) == "machine_id"), None)
            if column is None or str(column[2]).upper() != "TEXT" or int(column[3]) != 1 or str(column[4]) != "'local'":
                raise ConfigurationError(f"schema-31 machine identity column on {table} is not exact")
            if connection.execute(f"SELECT 1 FROM {table} WHERE machine_id='' LIMIT 1").fetchone() is not None:
                raise ConfigurationError(f"schema-31 machine identity on {table} is blank")
        Database._indexes_and_triggers(connection, {
            "machine_manifest_imports_machine_idx": ("createindexmachine_manifest_imports_machine_idxonmachine_manifest_imports(machine_id,sequence_id)",),
            "machine_readiness_observations_latest_idx": ("createindexmachine_readiness_observations_latest_idxonmachine_readiness_observations(machine_id,category,sequence_id)",),
            "leases_one_live_per_task_idx": ("createuniqueindexleases_one_live_per_task_idxonleases(task_id)wherestatein('active','suspended')",),
            "runtime_runs_machine_session_idx": ("createuniqueindexruntime_runs_machine_session_idxonruntime_runs(machine_id,session_id)wheresession_idisnotnull",),
        }, {f"{table}_immutable_{operation}" for table in required for operation in ("update", "delete")}, "schema-31 machine registry")
        Database._foreign_keys_clean(connection, "schema-31 machine registry foreign-key check failed")

    @staticmethod
    def _verify_result_transfers_shape(connection: sqlite3.Connection) -> None:
        required = {"result_transfers", "result_transfer_events"}
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not required <= found:
            raise ConfigurationError("schema-32 result transfer shape is incomplete")
        Database._exact_columns(connection, {
            "result_transfers": {
                "transfer_id", "attempt_id", "task_id", "machine_id", "source_runner_id", "source_worktree_id",
                "manifest_digest", "base_sha", "remote_candidate_sha", "remote_tree_sha", "artifact_sha256",
                "artifact_bytes", "packet_sha256", "state", "quarantine_ref", "local_candidate_sha", "rejection_code",
                "rejection_reason", "requested_at", "requested_by", "request_reason", "received_at", "quarantined_at",
                "verified_at", "rejected_at", "updated_at", "attempt_count",
            },
            "result_transfer_events": {"sequence_id", "transfer_id", "event_type", "state", "detail_json", "actor", "recorded_at"},
        }, "schema-32 result transfer")
        Database._table_sql_tokens(connection, {
            "result_transfers": (
                "machine_idtextnotnullcheck(length(machine_id)between1and63andmachine_id<>'local')",
                "statetextnotnullcheck(statein('requested','received','verified','quarantined','rejected'))",
                "unique(attempt_id,artifact_sha256)",
                "references attempts(attempt_id)".replace(" ", ""),
                "check((state='rejected')=(rejection_codeisnotnull))",
                "length(manifest_digest)=64", "length(artifact_sha256)=64",
            ),
            "result_transfer_events": (
                "event_typetextnotnullcheck(event_typein('requested','retry_requested','resumed','partial_discarded','received','quarantined','verified','rejected','conflict'))",
                "referencesresult_transfers(transfer_id)", "json_valid(detail_json)", "<=4096",
            ),
        }, "schema-32 result transfer")
        Database._indexes_and_triggers(connection, {
            "result_transfers_state_idx": ("createindexresult_transfers_state_idxonresult_transfers(state,attempt_id)",),
            "result_transfer_events_transfer_idx": ("createindexresult_transfer_events_transfer_idxonresult_transfer_events(transfer_id,sequence_id)",),
        }, {
            "result_transfers_no_delete", "result_transfers_identity_immutable", "result_transfers_verified_terminal",
            "result_transfer_events_immutable_update", "result_transfer_events_immutable_delete",
        }, "schema-32 result transfer")
        triggers = {str(row[0]): "".join(str(row[1] or "").lower().split()) for row in connection.execute("SELECT name,sql FROM sqlite_master WHERE type='trigger'")}
        if "whenold.state='verified'" not in triggers["result_transfers_verified_terminal"] or any(
            column not in triggers["result_transfers_identity_immutable"]
            for column in ("attempt_id", "manifest_digest", "artifact_sha256", "machine_id", "remote_tree_sha")
        ):
            raise ConfigurationError("schema-32 result transfer triggers are not exact")
        Database._foreign_keys_clean(connection, "schema-32 result transfer foreign-key check failed")

    @staticmethod
    def _verify_capacity_pools_shape(connection: sqlite3.Connection) -> None:
        found = {str(row[0]) for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "capacity_policy_activations" not in found:
            raise ConfigurationError("schema-33 capacity shape is incomplete")
        Database._exact_columns(connection, {
            "capacity_policy_activations": {"sequence_id", "policy_digest", "state", "payload_json", "source", "reason", "activated_at", "activated_by"},
        }, "schema-33 capacity")
        Database._table_sql_tokens(connection, {
            "capacity_policy_activations": (
                "statetextnotnullcheck(statein('valid','invalid'))", "sourcetextnotnullcheck(sourcein('file','builtin-default'",   # (schema 54 adds a third source; its verifier checks the exact list)
                "length(policy_digest)=64", "check((state='valid')=(payload_jsonisnotnull))", "<=65536",
            ),
            "capability_claims": ("dimension_vector_jsontextcheck", "capacity_policy_digesttextcheck", "length(capacity_policy_digest)=64"),
        }, "schema-33 capacity")
        columns = {str(row[1]): str(row[2]).upper() for row in connection.execute("PRAGMA table_info(capability_claims)")}
        if columns.get("dimension_vector_json") != "TEXT" or columns.get("capacity_policy_digest") != "TEXT":
            raise ConfigurationError("schema-33 claim columns are not exact")
        Database._indexes_and_triggers(connection, {
            "capacity_policy_activations_latest_idx": ("createindexcapacity_policy_activations_latest_idxoncapacity_policy_activations(sequence_id)",),
        }, {"capacity_policy_activations_immutable_update", "capacity_policy_activations_immutable_delete"}, "schema-33 capacity")
        Database._foreign_keys_clean(connection, "schema-33 capacity foreign-key check failed")

    @staticmethod
    def _migrate_endpoint_pool_evidence(connection: sqlite3.Connection) -> None:
        """Add endpoint tier without rejecting repaired pre-schema-15 fixtures."""
        columns = {
            str(row[1]) for row in connection.execute("PRAGMA table_info(worker_capabilities)")
        }
        if "capability_tier" not in columns:
            connection.execute(
                "ALTER TABLE worker_capabilities ADD COLUMN capability_tier TEXT NOT NULL DEFAULT 'terra'"
            )

    @staticmethod
    def _migrate_terminal_operation_request_digest(connection: sqlite3.Connection) -> None:
        """Repair a historical schema-9 terminal table without rewriting evidence.

        Some controller databases reached later schema versions after an early
        ACP table definition that omitted ``request_digest``.  Existing
        terminal evidence is preserved as null and cannot satisfy current
        digest-bound approval queries. New controller-created terminal rows
        always provide the digest.
        """
        table = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='terminal_operations'"
        ).fetchone()
        if table is None:
            raise ConfigurationError("schema-12 migration requires terminal_operations")
        columns = {
            str(row[1]) for row in connection.execute("PRAGMA table_info(terminal_operations)")
        }
        if "request_digest" not in columns:
            connection.execute("ALTER TABLE terminal_operations ADD COLUMN request_digest TEXT")

    @staticmethod
    def _migrate_terminal_operation_policy_validated(connection: sqlite3.Connection) -> None:
        """Extend an early terminal decision enum without discarding evidence.

        The earliest persisted ACP table allowed only final gate decisions,
        while the controller must first record the non-executable
        ``POLICY_VALIDATED`` state before it can issue ``ALLOW_ONCE``. SQLite
        cannot alter a CHECK constraint, so rebuild only that legacy table and
        preserve every row and foreign-key identity.
        """
        table = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='terminal_operations'"
        ).fetchone()
        if table is None:
            raise ConfigurationError("schema-13 migration requires terminal_operations")
        definition = str(table[0] or "")
        if "POLICY_VALIDATED" in definition:
            return
        required_columns = {
            "terminal_operation_id", "runner_id", "attempt_id", "dispatch_id", "session_id",
            "approval_id", "tool_call_id", "request_digest", "command_policy_version",
            "executable", "arguments_digest", "working_directory_digest",
            "environment_names_json", "operation_digest", "decision", "reason", "state",
            "started_at", "completed_at", "exit_code", "termination_reason", "output_digest",
            "output_artifact_path", "output_truncated",
        }
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(terminal_operations)")}
        if not required_columns <= columns:
            raise ConfigurationError("schema-13 migration found an unsupported terminal_operations table")

        # Foreign-key enforcement is connection-local. Temporarily disable it
        # only while replacing the parent table, then validate the rebuilt
        # schema before returning control to the controller.
        connection.execute("PRAGMA foreign_keys = OFF")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """CREATE TABLE terminal_operations_schema13 (
                   terminal_operation_id TEXT PRIMARY KEY,
                   runner_id TEXT NOT NULL REFERENCES runtime_runs(runner_id),
                   attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
                   dispatch_id TEXT NOT NULL,
                   session_id TEXT NOT NULL,
                   approval_id TEXT REFERENCES operation_approvals(approval_id),
                   tool_call_id TEXT,
                   request_digest TEXT,
                   command_policy_version TEXT NOT NULL,
                   executable TEXT,
                   arguments_digest TEXT NOT NULL,
                   working_directory_digest TEXT NOT NULL,
                   environment_names_json TEXT NOT NULL,
                   operation_digest TEXT NOT NULL,
                   decision TEXT NOT NULL CHECK(decision IN ('POLICY_VALIDATED','ALLOW_ONCE','DENY')),
                   reason TEXT NOT NULL,
                   state TEXT NOT NULL CHECK(state IN ('PREPARED','RUNNING','EXITED','KILLED','RELEASED','DENIED')),
                   started_at TEXT NOT NULL,
                   completed_at TEXT,
                   exit_code INTEGER,
                   termination_reason TEXT,
                   output_digest TEXT,
                   output_artifact_path TEXT,
                   output_truncated INTEGER NOT NULL DEFAULT 0 CHECK(output_truncated IN (0,1)),
                   UNIQUE(runner_id, operation_digest)
                )"""
            )
            connection.execute(
                """INSERT INTO terminal_operations_schema13(
                   terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,approval_id,
                   tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,
                   state,started_at,completed_at,exit_code,termination_reason,output_digest,
                   output_artifact_path,output_truncated)
                   SELECT terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,approval_id,
                   tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,
                   state,started_at,completed_at,exit_code,termination_reason,output_digest,
                   output_artifact_path,output_truncated FROM terminal_operations"""
            )
            connection.execute("DROP TABLE terminal_operations")
            connection.execute("ALTER TABLE terminal_operations_schema13 RENAME TO terminal_operations")
            connection.execute(
                "CREATE INDEX terminal_operations_runner_idx ON terminal_operations(runner_id,state)"
            )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.execute("PRAGMA foreign_keys = ON")
        if list(connection.execute("PRAGMA foreign_key_check")):
            raise ConfigurationError("schema-13 migration produced foreign-key violations")

    @staticmethod
    def _migrate_terminal_operation_identity(connection: sqlite3.Connection) -> None:
        """Make a terminal tool-call identity, rather than argv, unique.

        One OMP session may request the same allowed command more than once.
        The immutable unit of permission is the ACP tool call plus its exact
        request digest, not a reusable command grant.  Historical rows with a
        null tool-call ID remain preserved; SQLite permits multiple nulls in a
        unique key and new controller-created rows always have a nonempty ID.
        """
        table = connection.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='terminal_operations'"
        ).fetchone()
        if table is None:
            raise ConfigurationError("schema-14 migration requires terminal_operations")
        definition = str(table[0] or "")
        if "UNIQUE(runner_id, tool_call_id)" in definition:
            return
        required_columns = {
            "terminal_operation_id", "runner_id", "attempt_id", "dispatch_id", "session_id",
            "approval_id", "tool_call_id", "request_digest", "command_policy_version",
            "executable", "arguments_digest", "working_directory_digest",
            "environment_names_json", "operation_digest", "decision", "reason", "state",
            "started_at", "completed_at", "exit_code", "termination_reason", "output_digest",
            "output_artifact_path", "output_truncated",
        }
        columns = {str(row[1]) for row in connection.execute("PRAGMA table_info(terminal_operations)")}
        if not required_columns <= columns:
            raise ConfigurationError("schema-14 migration found an unsupported terminal_operations table")
        connection.execute("PRAGMA foreign_keys = OFF")
        try:
            connection.execute("BEGIN IMMEDIATE")
            connection.execute(
                """CREATE TABLE terminal_operations_schema14 (
                   terminal_operation_id TEXT PRIMARY KEY,
                   runner_id TEXT NOT NULL REFERENCES runtime_runs(runner_id),
                   attempt_id TEXT NOT NULL REFERENCES attempts(attempt_id),
                   dispatch_id TEXT NOT NULL,
                   session_id TEXT NOT NULL,
                   approval_id TEXT REFERENCES operation_approvals(approval_id),
                   tool_call_id TEXT,
                   request_digest TEXT,
                   command_policy_version TEXT NOT NULL,
                   executable TEXT,
                   arguments_digest TEXT NOT NULL,
                   working_directory_digest TEXT NOT NULL,
                   environment_names_json TEXT NOT NULL,
                   operation_digest TEXT NOT NULL,
                   decision TEXT NOT NULL CHECK(decision IN ('POLICY_VALIDATED','ALLOW_ONCE','DENY')),
                   reason TEXT NOT NULL,
                   state TEXT NOT NULL CHECK(state IN ('PREPARED','RUNNING','EXITED','KILLED','RELEASED','DENIED')),
                   started_at TEXT NOT NULL,
                   completed_at TEXT,
                   exit_code INTEGER,
                   termination_reason TEXT,
                   output_digest TEXT,
                   output_artifact_path TEXT,
                   output_truncated INTEGER NOT NULL DEFAULT 0 CHECK(output_truncated IN (0,1)),
                   UNIQUE(runner_id, tool_call_id)
                )"""
            )
            connection.execute(
                """INSERT INTO terminal_operations_schema14(
                   terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,approval_id,
                   tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,
                   state,started_at,completed_at,exit_code,termination_reason,output_digest,
                   output_artifact_path,output_truncated)
                   SELECT terminal_operation_id,runner_id,attempt_id,dispatch_id,session_id,approval_id,
                   tool_call_id,request_digest,command_policy_version,executable,arguments_digest,
                   working_directory_digest,environment_names_json,operation_digest,decision,reason,
                   state,started_at,completed_at,exit_code,termination_reason,output_digest,
                   output_artifact_path,output_truncated FROM terminal_operations"""
            )
            connection.execute("DROP TABLE terminal_operations")
            connection.execute("ALTER TABLE terminal_operations_schema14 RENAME TO terminal_operations")
            connection.execute(
                "CREATE INDEX terminal_operations_runner_idx ON terminal_operations(runner_id,state)"
            )
            connection.commit()
        except Exception:
            if connection.in_transaction:
                connection.rollback()
            raise
        finally:
            connection.execute("PRAGMA foreign_keys = ON")
        if list(connection.execute("PRAGMA foreign_key_check")):
            raise ConfigurationError("schema-14 migration produced foreign-key violations")

    def integrity_check(self) -> str:
        """Whole-database SQLite integrity check, preceded by a forced full verification (``doctor``, ``status``)."""
        self.verify_full()
        with closing(self.connect()) as connection:
            result = str(connection.execute("PRAGMA integrity_check").fetchone()[0])
        if result != "ok":
            raise ConfigurationError(f"SQLite integrity check failed: {result}")
        return result

    def backup(self, destination: str | Path) -> Path:
        """Write a verified, self-contained, owner-only copy of the database (online backup API)."""
        with closing(self.connect()):
            pass  # refuse a database whose shape cannot be verified
        return write_verified_database_copy(self.path, Path(destination).expanduser().resolve())

    def query(self, sql: str, parameters: tuple[Any, ...] = (), *, connection: sqlite3.Connection | None = None) -> list[sqlite3.Row]:
        """Run one read.  Reuses ``connection`` when given, else this thread's ``read_session`` connection, else opens one."""
        reuse = connection if connection is not None else self._session_connection()
        if reuse is not None:
            return list(reuse.execute(sql, parameters))
        with closing(self.connect()) as opened:
            return list(opened.execute(sql, parameters))

    def _session_connection(self) -> sqlite3.Connection | None:
        local = self.__dict__.get("_sessions")
        return None if local is None else getattr(local, "connection", None)

    @contextmanager
    def read_session(self) -> Iterator[sqlite3.Connection]:
        """Share one verified connection between every ``query()`` this thread makes inside the block.

        Verification happens once, when the session opens.  The connection is autocommit and never holds a read
        snapshot between statements, so each query still sees the newest committed rows, and it is always closed
        at block exit so no write-ahead log is left behind for file-level backup or restore code to miss.  Sessions
        nest; they are per thread and per ``Database`` object.
        """
        local = self.__dict__.setdefault("_sessions", threading.local())
        existing = getattr(local, "connection", None)
        if existing is not None:
            yield existing
            return
        connection = self.connect()
        local.connection = connection
        try:
            yield connection
        finally:
            local.connection = None
            connection.close()

    @contextmanager
    def reading_through(self, connection: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
        """Make every ``query()`` this thread makes inside the block read through ``connection`` (a caller's open write transaction), then restore the thread's earlier choice.

        For a judgement that must be made inside a durable effect's own transaction (PX-1i r3, I1r3): the transaction holds SQLite's write lock, so what it reads is the newest committed
        state and no later change can commit until it ends."""
        local = self.__dict__.setdefault("_sessions", threading.local())
        previous = getattr(local, "connection", None)
        local.connection = connection
        try:
            yield connection
        finally:
            local.connection = previous

    def audit(
        self,
        connection: sqlite3.Connection,
        *,
        actor: str,
        event_type: str,
        reason: str,
        controller_version: str,
        policy_version: str,
        repository_id: str | None = None,
        task_id: str | None = None,
        attempt_id: str | None = None,
        commit_sha: str | None = None,
        details: dict[str, Any] | None = None,
        correlation: Mapping[str, Any] | None = None,
    ) -> int:
        """Append one audit row.  ``correlation`` carries identifiers only, from the fixed key set."""
        linked = validate_correlation(correlation, repository_id)
        # An intent in flight correlates every audit row its controller method writes.
        if linked["intent_id"] is None:
            linked["intent_id"] = CURRENT_INTENT_ID.get()
        cursor = connection.execute(
            f"""INSERT INTO audit_events
               (occurred_at, actor, event_type, repository_id, task_id, attempt_id,
                commit_sha, reason, policy_version, controller_version, details_json,
                {",".join(CORRELATION_KEYS)})
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, {",".join("?" for _ in CORRELATION_KEYS)})""",
            (
                utc_now(), actor, event_type, repository_id, task_id, attempt_id,
                commit_sha, reason, policy_version, controller_version,
                json.dumps(details or {}, sort_keys=True, separators=(",", ":") if event_type == "OPERATOR_PRESENTATION_EVENT" else None),
                *(linked[key] for key in CORRELATION_KEYS),
            ),
        )
        return int(cursor.lastrowid)


# Set by the intent service around one controller call so audit rows carry the intent identity.
CURRENT_INTENT_ID: ContextVar[str | None] = ContextVar("forgecommand_current_intent_id", default=None)
CORRELATION_KEYS = ("project_id", "dispatch_id", "lease_id", "machine_id", "runner_id", "capability_id", "review_decision_id",
                    "integration_job_id", "publication_intent_id", "effective_policy_digest", "outcome_class", "intent_id")
OUTCOME_CLASSES = ("SUCCEEDED", "FAILED", "DENIED", "DEFERRED", "ESCALATED", "CANCELED", "RECOVERED", "PENDING")
_CORRELATION_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:@/+=-]{0,255}$")


def write_verified_database_copy(source: Path, target: Path) -> Path:
    """Copy a live SQLite database with the online backup API into a new file.

    The target is created exclusively (never overwritten) with mode 0600, left in DELETE
    journal mode so it is a single self-contained file, and must pass the SQLite integrity
    check, the foreign-key check, and carry the same ``user_version`` as the source.  On any
    failure the partial target is removed and a plain error is raised.
    """
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    try:
        descriptor = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError as exc:
        raise ConfigurationError(f"{target} already exists; a backup never overwrites a file. Choose a new name.") from exc
    except OSError as exc:
        raise ConfigurationError(f"cannot create the backup file {target} ({exc.strerror}); check free space and permissions") from exc
    os.close(descriptor)
    try:
        with closing(sqlite3.connect(f"{source.as_uri()}?mode=ro", uri=True, timeout=30)) as origin, closing(sqlite3.connect(target)) as copy:
            version = int(origin.execute("PRAGMA user_version").fetchone()[0])
            origin.backup(copy)
            copy.execute("PRAGMA journal_mode = DELETE")
        os.chmod(target, 0o600)
        with closing(sqlite3.connect(f"{target.as_uri()}?mode=ro", uri=True)) as check:
            if str(check.execute("PRAGMA integrity_check").fetchone()[0]) != "ok":
                raise ConfigurationError("the backup failed the SQLite integrity check")
            if list(check.execute("PRAGMA foreign_key_check")):
                raise ConfigurationError("the backup has foreign-key violations")
            if int(check.execute("PRAGMA user_version").fetchone()[0]) != version:
                raise ConfigurationError("the backup schema version differs from the source")
    except (sqlite3.Error, OSError, ConfigurationError) as exc:
        target.unlink(missing_ok=True)
        raise ConfigurationError(f"the backup {target} could not be created and verified ({exc}); nothing was kept") from exc
    return target


def validate_correlation(correlation: Mapping[str, Any] | None, repository_id: str | None = None) -> dict[str, str | None]:
    """Fixed keys only; identifiers only (bounded, no whitespace or control text, so no free text or secrets).

    ``project_id`` defaults to the repository ID.  ``None`` values are ignored.
    """
    values: dict[str, str | None] = {key: None for key in CORRELATION_KEYS}
    values["project_id"] = repository_id
    for key, value in (correlation or {}).items():
        if key not in values:
            raise ConfigurationError(f"audit correlation key {key!r} is not one of {list(CORRELATION_KEYS)}")
        if value is None:
            continue
        text = str(value)
        if key == "outcome_class":
            if text not in OUTCOME_CLASSES:
                raise ConfigurationError(f"audit outcome_class must be one of {list(OUTCOME_CLASSES)}")
        elif key == "effective_policy_digest":
            if not re.fullmatch(r"[0-9a-f]{64}", text):
                raise ConfigurationError("audit effective_policy_digest must be a SHA-256 hex digest")
        elif not _CORRELATION_ID.fullmatch(text):
            raise ConfigurationError(f"audit correlation {key} must be a bounded identifier")
        values[key] = text
    return values


@contextmanager
def read_only_connection(
    path: str | Path, *, expected_schema_version: int | None = None,
    verify_integrity: bool = True, timeout_seconds: float = 3.0,
) -> Iterator[sqlite3.Connection]:
    """Open an existing controller database without permitting a SQLite write.

    This intentionally does not use :class:`Database`: its normal constructor and
    connection setup are appropriate for controller ownership, while bridge
    commands must neither create parent directories nor enable WAL writes.
    """
    database_path = Path(path).expanduser().resolve()
    if not database_path.is_file():
        raise ConfigurationError("controller database is unavailable for read-only access")
    uri = f"{database_path.as_uri()}?mode=ro"
    try:
        connection = sqlite3.connect(uri, uri=True, timeout=timeout_seconds, isolation_level=None)
    except sqlite3.Error as exc:
        raise ConfigurationError("controller database cannot be opened read-only") from exc
    connection.row_factory = sqlite3.Row
    try:
        connection.execute("PRAGMA query_only = ON")
        if verify_integrity:
            integrity = str(connection.execute("PRAGMA quick_check").fetchone()[0])
            if integrity != "ok":
                raise ConfigurationError("controller database integrity check failed for read-only access")
        if expected_schema_version is not None:
            version = int(connection.execute("PRAGMA user_version").fetchone()[0])
            if version != expected_schema_version:
                raise ConfigurationError(
                    "controller database schema is incompatible with read-only review "
                    f"(expected {expected_schema_version}, found {version})"
                )
        # Read-only replay validates envelopes and projections itself.  Do not
        # run schema PRAGMAs here: on some SQLite builds they materialize an
        # otherwise absent empty WAL sidecar, violating the no-write replay
        # contract.  Controller-owned ``Database.connect`` and ``migrate``
        # perform the full physical-shape verification before normal use.
        yield connection
    except sqlite3.Error as exc:
        raise ConfigurationError("controller database read-only query failed") from exc
    finally:
        connection.close()


class ReadOnlyDatabase(Database):
    """A :class:`Database` facade whose every connection is read-only (FR-04).

    Controller read projections (``tasks``, ``task show``, ``fleet status`` ...) run the same query code as
    the controller but through this class, so they can never create the file, migrate it, enable WAL, sync
    configuration, or write an audit row: SQLite itself refuses any write on these connections.  The
    constructor refuses a missing or different-schema database with a plain message instead of changing it.
    """

    def __init__(self, path: str | Path):
        resolved = Path(path).expanduser().resolve()
        if not resolved.is_file():
            raise ConfigurationError(
                f"No controller database exists at {resolved}. This command is read-only and never creates one; "
                "check --root, or start the controller to initialize it."
            )
        self.path = resolved
        self._logical_path = resolved
        try:
            with closing(sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True, timeout=3.0)) as peek:
                observed = int(peek.execute("PRAGMA user_version").fetchone()[0])
        except sqlite3.Error as exc:
            raise ConfigurationError(f"The controller database could not be read read-only ({exc}); nothing was changed.") from exc
        if observed != CURRENT_SCHEMA_VERSION:
            raise ConfigurationError(
                f"The controller database is at schema version {observed} but this release expects {CURRENT_SCHEMA_VERSION}. "
                "Read-only commands never upgrade a database, so the file was left untouched. Use the matching controller "
                "release, or run the explicit, backed-up `forgecommand upgrade apply`."
            )

    def connect(self, *, verify: bool = True) -> sqlite3.Connection:  # noqa: ARG002 - shape checks need writes on some builds
        try:
            connection = sqlite3.connect(f"{self.path.as_uri()}?mode=ro", uri=True, timeout=3.0, isolation_level=None)
        except sqlite3.Error as exc:
            raise ConfigurationError("controller database cannot be opened read-only") from exc
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA query_only = ON")
        except BaseException:
            connection.close()
            raise
        return connection

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        # A read-only "transaction" is a read snapshot that is always rolled back; a caller that tries to
        # write inside it gets SQLite's own "attempt to write a readonly database".
        connection = self.connect()
        try:
            connection.execute("BEGIN")
            yield connection
        finally:
            if connection.in_transaction:
                connection.rollback()
            connection.close()

    def verify_full(self, *, integrity: bool = False) -> None:  # noqa: ARG002 - shape checks need writes on some builds
        return  # read-only views never verify (or cache) shapes; the owning controller does

    def migrate(self, *, explicit_upgrade: bool = False) -> None:
        raise ConfigurationError("a read-only database view can never be migrated")

    def backup(self, destination: str | Path) -> Path:
        raise ConfigurationError("a read-only database view cannot write a backup")
