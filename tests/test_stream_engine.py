"""Offline tests for the stream-layer selection engine."""
import os
import sys
import threading
import unittest
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import stream_engine as se  # noqa: E402


class CatalogueTest(unittest.TestCase):
    def test_catalogue_matches_the_group(self):
        for mod in se.GROUP_TAG:
            self.assertIn(mod, se.CATALOGUE)
        self.assertEqual(len(se.CATALOGUE), 29)
        self.assertEqual(len(se.GROUP_TAG), 22)

    def test_tag_group_is_the_catalogue_minus_seven(self):
        # Tag is the default group minus six; the default group is the catalogue minus stop_drop_roll.
        # Pinned so the exclusions documented beside the catalogue cannot drift from the served pool.
        self.assertEqual(sorted(set(se.CATALOGUE) - set(se.GROUP_TAG)),
                         ["game_mod_nerfed", "game_mod_points_b_gone",
                          "game_mod_rise_from_your_graves", "game_mod_shady_business",
                          "game_mod_spiritual_cleansing", "game_mod_stop_drop_roll",
                          "game_mod_vengeful_spirits"])


class PollTest(unittest.TestCase):
    def test_options_are_distinct_and_from_the_group(self):
        rng = se.random.Random(7)
        opts = se.pick_options(rng, 3)
        self.assertEqual(len(opts), 3)
        self.assertEqual(len(set(opts)), 3)
        for o in opts:
            self.assertIn(o, se.GROUP_TAG)

    def test_tally_grows_and_closes_with_a_winner(self):
        rng = se.random.Random(1)
        poll = se.Poll("p1", se.pick_options(rng, 3), opened_at=0, duration=10, audience=20, rng=rng)
        early = poll.state(1)["votes"]
        late = poll.state(9)["votes"]
        self.assertLessEqual(sum(early.values()), sum(late.values()))
        final = poll.state(10)
        self.assertTrue(final["closed"])
        self.assertIn(final["winner"], poll.options)
        self.assertEqual(sum(final["votes"].values()), 20)

    def test_submit_only_while_open(self):
        rng = se.random.Random(2)
        poll = se.Poll("p2", se.pick_options(rng, 2), opened_at=0, duration=5, audience=2, rng=rng)
        se_session = se.StreamSession("chan", seed=2, window=5, audience=2)
        se_session.poll = poll
        self.assertTrue(se_session.submit(poll.options[0], 1))
        self.assertFalse(se_session.submit("game_mod_not_a_mod", 1))
        # A vote after the window lands in the next poll, which is the behaviour a live service wants.
        later = se_session.current(99)
        self.assertIsNot(later, poll)
        self.assertTrue(se_session.submit(later.options[0], 99))

    def test_same_seed_same_poll(self):
        a = se.StreamSession("chan", seed=11, window=10, audience=5)
        b = se.StreamSession("chan", seed=11, window=10, audience=5)
        self.assertEqual(a.state(0)["options"], b.state(0)["options"])
        self.assertEqual(a.state(3)["votes"], b.state(3)["votes"])


class RotationTest(unittest.TestCase):
    def test_every_catalogued_mod_has_a_bingo_slot(self):
        self.assertEqual(len(se.BINGO_GROUP), 29)
        self.assertEqual(set(se.BINGO_GROUP), set(se.CATALOGUE))
        self.assertEqual(set(se.BINGO_GROUP.values()), set(se.BINGO_SLOTS))
        for mod in se.GROUP_TAG:
            self.assertIn(mod, se.BINGO_GROUP)

    def test_one_mod_per_slot_from_its_own_group(self):
        rot = se.Rotation(seed=3)
        for now in range(0, 1200, 7):
            slots = rot.state(now)["slots"]
            self.assertEqual(len({s["slot"] for s in slots}), len(slots))
            for s in slots:
                self.assertEqual(se.BINGO_GROUP[s["mod"]], s["slot"])
                self.assertIn(s["mod"], se.GROUP_TAG)
                self.assertGreaterEqual(s["remaining"], 0)

    def test_a_slot_hands_over_without_a_gap_or_a_repeat(self):
        rot = se.Rotation(seed=4)
        previous = {}
        for now in range(0, 1800):
            for s in rot.state(now)["slots"]:
                old = previous.get(s["slot"])
                if old is not None and old["mod"] != s["mod"]:
                    self.assertEqual(s["started_at"], old["ends_at"])
                    self.assertNotEqual(s["mod"], old["mod"])
                previous[s["slot"]] = s
            self.assertLessEqual(len(rot.mods(now)), 4)

    def test_a_jumped_clock_matches_a_stepped_one(self):
        stepped = se.Rotation(seed=5)
        jumped = se.Rotation(seed=5)
        stepped.state(0)
        jumped.state(0)
        for now in range(1, 901):
            stepped.state(now)
        self.assertEqual(stepped.mods(900), jumped.mods(900))
        self.assertEqual(stepped.state(900)["slots"], jumped.state(900)["slots"])

    def test_same_seed_same_rotation(self):
        a = se.Rotation(seed=9, pool=se.GROUP_TAG[:12])
        b = se.Rotation(seed=9, pool=se.GROUP_TAG[:12])
        self.assertEqual([a.mods(t) for t in (0, 60, 300)], [b.mods(t) for t in (0, 60, 300)])

    def test_weighted_draw_favours_heavy_mods(self):
        rot = se.Rotation(seed=13)
        counts = {}
        for _ in range(2000):
            mod = rot._pick(2, None, 0)
            counts[mod] = counts.get(mod, 0) + 1
        # Group 2 weights: energy_drink 4, moon_boots 4, pogo 3, xray_glasses 3, bonus_bonus 2, puke_town 1.
        heavy = counts.get("game_mod_energy_drink", 0) + counts.get("game_mod_moon_boots", 0)
        self.assertGreater(heavy, counts.get("game_mod_puke_town", 0) * 3)

    def test_empty_pool_yields_no_slots(self):
        rot = se.Rotation(seed=1, pool=[])
        self.assertEqual(rot.state(0)["slots"], [])
        self.assertEqual(rot.mods(999), [])

    def test_a_slot_without_a_legal_successor_reports_empty_then_reseeds(self):
        rot = se.Rotation(seed=1, pool=["game_mod_puke_town"])   # the only group-2 member offered
        self.assertEqual([s["mod"] for s in rot.state(0)["slots"]], ["game_mod_puke_town"])
        self.assertEqual(rot.state(20)["slots"], [])              # 15 s over, no successor allowed
        self.assertEqual([s["mod"] for s in rot.state(21)["slots"]], ["game_mod_puke_town"])


class ProfileTest(unittest.TestCase):
    def test_profile_describes_the_pool_it_serves(self):
        prof = se.profile()
        self.assertEqual(prof["mode"], "tag")
        self.assertEqual(prof["pool_size"], len(se.GROUP_TAG))
        self.assertEqual(len(prof["mods"]), prof["pool_size"])
        for m in prof["mods"]:
            self.assertEqual(m["duration"], se.CATALOGUE[m["mod"]][0])
            self.assertEqual(m["weight"], se.CATALOGUE[m["mod"]][1])
            self.assertEqual(m["slot"], se.BINGO_GROUP[m["mod"]])
        self.assertEqual(prof["rules"]["duration_seconds"], {"min": 15, "max": 60})
        self.assertEqual(prof["rules"]["weight_range"], {"min": 1, "max": 4})
        self.assertFalse(prof["rules"]["rotation_uses_votes"])
        self.assertEqual(prof["slots"], [1, 2, 3, 4])

    def test_profile_reflects_the_knobs_the_service_uses(self):
        prof = se.profile(window=40, audience=3, seed=7, rotation_seed=8, options=4)
        self.assertEqual((prof["window"], prof["audience"], prof["seed"], prof["rotation_seed"]),
                         (40, 3, 7, 8))
        self.assertEqual(prof["rules"]["vote_window_seconds"], 40)
        self.assertEqual(prof["rules"]["poll_options"], 4)

    def test_an_undecoded_mode_is_rejected_by_name(self):
        with self.assertRaises(KeyError) as caught:
            se.profile(mode="bitball")
        self.assertIn("tag", str(caught.exception))



class ConcurrencyTest(unittest.TestCase):
    def test_concurrent_votes_are_all_recorded(self):
        """One channel's session is reached from parallel handler threads; votes must all land.

        The session's lock is hardening, not a fix for a reproduced failure: at 48 and 32 barrier-released threads
        the unlocked version did not fail (the GIL keeps the short critical sections effectively atomic on this
        machine). The hazards it closes are real if that stops being true — a `list.sort()` over a list another
        thread appends to, two first calls each starting a poll and burning an id, and `random.Random` draws
        interleaving across threads — and every other piece of shared state in the mock is already locked, so the
        engine should not be the exception. This test holds the property those paths must keep.
        """
        session = se.StreamSession("room", seed=3, window=60, audience=8)
        now = time.time()
        option = session.current(now).options[0]
        # Only the audience votes scheduled at or before `now` are part of the tally yet; the real votes all carry
        # `at = now`, so the final total is exactly this plus 48.
        audience_so_far = sum(session.state(now)["votes"].values())
        accepted = []

        def vote():
            accepted.append(session.submit(option, now))

        threads = [threading.Thread(target=vote) for _ in range(48)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(accepted, [True] * 48)
        counts = session.state(now)["votes"]
        self.assertGreaterEqual(counts[option], 48)
        self.assertEqual(sum(counts.values()), audience_so_far + 48)


class AudienceSessionTest(unittest.TestCase):
    def test_poll_state_mixes_simulated_and_real_votes(self):
        session = se.AudienceSession("chan", seed=3, window=30.0, audience=5, options=3)
        first = session.state(1.0)
        poll_id = first["poll"]["poll_id"]
        option = first["poll"]["options"][0]
        before = session.state(2.0)["poll"]
        result = session.submit(option, 2.0, "viewer-1", poll_id)
        self.assertEqual(result, {"accepted": True, "changed": True,
                                  "poll_id": poll_id})
        after = session.state(2.0, voter="viewer-1")
        counts = after["poll"]["votes"]
        self.assertEqual(counts[option], before["votes"][option] + 1)
        self.assertEqual(after["poll"]["total_votes"],
                         before["total_votes"] + 1)
        self.assertEqual(after["voted_for"], option)
        self.assertEqual(after["poll"]["leader"],
                         max(counts, key=lambda k: (counts[k], k)))

    def test_revote_replaces_previous_choice_once_per_voter(self):
        session = se.AudienceSession("chan", seed=4, window=30.0, audience=0, options=3)
        state = session.state(0.0)
        poll_id = state["poll"]["poll_id"]
        first, second = state["poll"]["options"][:2]
        self.assertTrue(session.submit(first, 1.0, "v1")["changed"])
        self.assertTrue(session.submit(second, 2.0, "v1")["changed"])
        state = session.state(2.0, voter="v1")
        self.assertEqual(state["poll"]["votes"], {first: 0, second: 1,
                                                  state["poll"]["options"][2]: 0})
        self.assertEqual(state["poll"]["total_votes"], 1)
        self.assertEqual(state["voted_for"], second)
        repeat = session.submit(second, 3.0, "v1", poll_id)
        self.assertTrue(repeat["accepted"])
        self.assertFalse(repeat["changed"])
        self.assertEqual(session.state(3.0)["poll"]["total_votes"], 1)
        self.assertTrue(session.submit(first, 4.0, "v2")["changed"])
        self.assertEqual(session.state(4.0)["poll"]["total_votes"], 2)

    def test_invalid_option_and_stale_poll_are_rejected(self):
        session = se.AudienceSession("chan", seed=5, window=30.0, audience=0, options=3)
        state = session.state(0.0)
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        bad_option = session.submit("game_mod_not_a_mod", 1.0, "v1", poll_id)
        self.assertEqual(bad_option, {"accepted": False, "error": "invalid option",
                                      "poll_id": poll_id})
        stale = session.submit(option, 1.0, "v1", "a999")
        self.assertEqual(stale, {"accepted": False, "error": "poll changed",
                                 "poll_id": poll_id})
        no_voter = session.submit(option, 1.0, "")
        self.assertEqual(no_voter, {"accepted": False, "error": "viewer required",
                                    "poll_id": poll_id})
        self.assertEqual(session.state(1.0)["poll"]["total_votes"], 0)

    def test_rollover_applies_winner_for_catalogue_duration(self):
        session = se.AudienceSession("chan", seed=6, window=10.0, audience=0, options=3)
        state = session.state(0.0)
        poll_id = state["poll"]["poll_id"]
        option = state["poll"]["options"][0]
        self.assertTrue(session.submit(option, 1.0, "v1", poll_id)["accepted"])
        closing = session.state(10.0)
        self.assertEqual(closing["poll"]["poll_id"], "a2")
        self.assertEqual(closing["poll"]["opens_at"], 10.0)
        self.assertEqual(closing["poll"]["closes_at"], 20.0)
        override = closing["override"]
        self.assertEqual(override["mod"], option)
        self.assertEqual(override["poll_id"], poll_id)
        self.assertEqual(override["started_at"], 10.0)
        self.assertEqual(override["ends_at"],
                         10.0 + se.CATALOGUE[option][0])
        self.assertEqual(len(session.history), 1)
        self.assertEqual(session.history[0]["winner"], option)
        self.assertIsNone(session.state(override["ends_at"])["override"])

    def test_tie_break_prefers_lexicographically_greater_mod_and_no_votes_has_no_winner(self):
        session = se.AudienceSession("chan", seed=7, window=5.0, audience=0, options=3)
        state = session.state(0.0)
        poll_id = state["poll"]["poll_id"]
        a, b = sorted(state["poll"]["options"][:2])
        session.submit(a, 1.0, "v1", poll_id)
        session.submit(b, 1.0, "v2", poll_id)
        tie = session.state(5.0)
        self.assertEqual(tie["override"]["mod"], max(a, b))
        self.assertIsNone(session.state(tie["override"]["ends_at"])["override"])
        quiet = se.AudienceSession("chan", seed=7, window=5.0, audience=0, options=3)
        quiet.state(0.0)
        self.assertIsNone(quiet.state(5.0)["override"])
        self.assertEqual(quiet.history[0]["winner"], None)
        self.assertIsNone(quiet.state(10.0)["override"])

    def test_same_seed_same_schedule_and_rotation_is_untouched(self):
        rotation = se.Rotation(seed=7)
        before = rotation.state(300.0)
        a = se.AudienceSession("chan", seed=9, window=10.0, audience=4, options=3)
        b = se.AudienceSession("chan", seed=9, window=10.0, audience=4, options=3)
        self.assertEqual(a.state(0.0)["poll"], b.state(0.0)["poll"])
        a.state(30.0)
        b.state(30.0)
        self.assertEqual(a.state(30.0)["poll"], b.state(30.0)["poll"])
        self.assertEqual(rotation.state(300.0), before)

    def test_non_finite_window_is_rejected(self):
        for bad in (0, 0.0, -1.0, True, float("nan"),
                    float("inf"), float("-inf")):
            with self.assertRaises(ValueError):
                se.AudienceSession("chan", window=bad)
        self.assertEqual(se.AudienceSession("chan", window=0.001).window, 0.001)

    def test_overflowing_override_numbers_are_rejected(self):
        for bad in (10 ** 400, -(10 ** 400)):
            with self.assertRaises(ValueError):
                se.AudienceSession("chan", override={"mod": "game_mod_floor_is_lava",
                                                     "started_at": bad, "ends_at": bad})


if __name__ == "__main__":
    unittest.main()

class ActiveSlotTest(unittest.TestCase):
    def test_newest_running_slot_wins(self):
        rot = se.Rotation(seed=4)
        now = 1_800_000_000
        slots = rot.state(now)["slots"]
        self.assertTrue(slots)
        active = rot.active_slot(now)
        newest = max(slots, key=lambda s: (s["started_at"], -s["slot"]))
        self.assertEqual(active["mod"], newest["mod"])
        self.assertGreater(active["remaining"], 0)

    def test_empty_pool_has_no_active_slot(self):
        rot = se.Rotation(seed=4, pool=[])
        self.assertIsNone(rot.active_slot(1_800_000_000))
