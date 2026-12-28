import unittest

from forgecommand.errors import StateTransitionError
from forgecommand.states import TaskState, can_transition, validate_transition


class StateTests(unittest.TestCase):
    def test_happy_path(self):
        path = [
            TaskState.QUEUED, TaskState.READY, TaskState.LEASED, TaskState.RUNNING,
            TaskState.RESULT_PENDING, TaskState.VERIFYING_CODE, TaskState.CODE_VALID,
            TaskState.DOC_IMPACT_CHECK, TaskState.READY_FOR_INTEGRATION,
            TaskState.INTEGRATING, TaskState.ACCEPTED,
        ]
        for source, target in zip(path, path[1:]):
            self.assertTrue(can_transition(source, target), (source, target))

    def test_done_does_not_skip_verification(self):
        self.assertFalse(can_transition(TaskState.RUNNING, TaskState.ACCEPTED))
        with self.assertRaises(StateTransitionError):
            validate_transition(TaskState.RUNNING, TaskState.ACCEPTED)

    def test_automated_review_is_a_non_integrable_gate(self):
        self.assertTrue(can_transition(TaskState.DOC_IMPACT_CHECK, TaskState.AUTOMATED_REVIEW))
        self.assertTrue(can_transition(TaskState.READY_FOR_INTEGRATION, TaskState.AUTOMATED_REVIEW))
        self.assertTrue(can_transition(TaskState.AUTOMATED_REVIEW, TaskState.READY_FOR_INTEGRATION))
        self.assertFalse(can_transition(TaskState.AUTOMATED_REVIEW, TaskState.INTEGRATING))

    def test_cancel_preserves_two_step_semantics(self):
        self.assertTrue(can_transition(TaskState.RUNNING, TaskState.CANCEL_REQUESTED))
        self.assertTrue(can_transition(TaskState.CANCEL_REQUESTED, TaskState.CANCELED))
        self.assertFalse(can_transition(TaskState.RUNNING, TaskState.CANCELED))

    def test_terminal_states_are_terminal(self):
        for state in (TaskState.ACCEPTED, TaskState.FAILED, TaskState.CANCELED):
            self.assertFalse(can_transition(state, TaskState.QUEUED))


if __name__ == "__main__":
    unittest.main()
