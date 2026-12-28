import unittest

from forgecommand.scheduler import SchedulableTask, choose_tasks, conflict_score


def task(name, repo="r", priority=100, scope=("src/**",), risk="MEDIUM"):
    return SchedulableTask(name, repo, priority, name, risk, scope)


class SchedulerTests(unittest.TestCase):
    def test_deterministic_order(self):
        selected = choose_tasks(
            [task("b", repo="two"), task("a", repo="one", priority=1)], [], 2
        )
        self.assertEqual([item.task_id for item in selected], ["a", "b"])

    def test_overlap_serializes_same_repo(self):
        selected = choose_tasks([task("b", scope=("src/b.py",))], [task("a", scope=("src/*.py",))], 4)
        self.assertEqual(selected, [])

    def test_different_repositories_can_run(self):
        selected = choose_tasks([task("b", repo="two")], [task("a", repo="one")], 4)
        self.assertEqual([item.task_id for item in selected], ["b"])

    def test_conflict_scoring(self):
        self.assertEqual(conflict_score(["src/a.py"], ["src/*.py"]), 2)
        self.assertEqual(conflict_score(["src/a.py"], ["src2/b.py"]), 0)


if __name__ == "__main__":
    unittest.main()
