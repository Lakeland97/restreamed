"""The stream layer's selection engine: polls, a simulated audience, and weighted mod choice.

Pure logic, no HTTP and no clock of its own — the mock passes `now` in, tests pass a fixed one. The
catalogue numbers are the game's own template parameters (duration in seconds, selection weight), decoded
from `templates.tplc`.
"""
import math
import threading
import random

# (duration, weight) per template, from ModComponent.templateData.
CATALOGUE = {
    "game_mod_big_head_mode": (30, 3), "game_mod_bonus_bonus": (30, 2),
    "game_mod_concrete_shoes": (30, 2), "game_mod_crabcore": (15, 2),
    "game_mod_energy_drink": (20, 4), "game_mod_floor_is_lava": (60, 4),
    "game_mod_make_it_rain": (45, 2), "game_mod_moon_boots": (60, 4),
    "game_mod_multi_ball": (30, 2), "game_mod_nerfed": (30, 2),
    "game_mod_no_touching": (30, 3), "game_mod_perpetual_motion": (15, 2),
    "game_mod_pleb": (15, 2), "game_mod_pogo": (30, 3),
    "game_mod_points_b_gone": (45, 2), "game_mod_puke_town": (15, 1),
    "game_mod_ragdoll": (30, 3), "game_mod_rise_from_your_graves": (30, 3),
    "game_mod_sandstorm": (45, 2), "game_mod_shady_business": (45, 2),
    "game_mod_shrink_ray": (30, 2), "game_mod_slo_thuggin": (30, 3),
    "game_mod_spiritual_cleansing": (30, 2), "game_mod_stop_drop_roll": (45, 1),
    "game_mod_ugh_ice_level": (60, 4), "game_mod_vengeful_spirits": (45, 2),
    "game_mod_wolf_among_us": (45, 2), "game_mod_xray_glasses": (45, 3),
    "game_mod_yakety_hill": (60, 4),
}

# Per-mode allow-lists from ModGroupComponent.mods.
GROUP_TAG = [
    "game_mod_concrete_shoes", "game_mod_crabcore", "game_mod_floor_is_lava",
    "game_mod_moon_boots", "game_mod_no_touching", "game_mod_perpetual_motion",
    "game_mod_pleb", "game_mod_pogo", "game_mod_sandstorm", "game_mod_shrink_ray",
    "game_mod_ugh_ice_level", "game_mod_xray_glasses", "game_mod_yakety_hill",
    "game_mod_bonus_bonus", "game_mod_multi_ball", "game_mod_make_it_rain",
    "game_mod_wolf_among_us", "game_mod_slo_thuggin", "game_mod_energy_drink",
    "game_mod_puke_town", "game_mod_ragdoll", "game_mod_big_head_mode",
]

# Bingo group per mod, from ModComponent.templateData. The four groups read as four slots; that a
# card holds at most one mod per slot is an inference from an array field and four group ids, not an
# observed rule, so callers may widen it.
BINGO_GROUP = {
    "game_mod_big_head_mode": 3, "game_mod_bonus_bonus": 2, "game_mod_concrete_shoes": 4,
    "game_mod_crabcore": 1, "game_mod_energy_drink": 2, "game_mod_floor_is_lava": 1,
    "game_mod_make_it_rain": 3, "game_mod_moon_boots": 2, "game_mod_multi_ball": 1,
    "game_mod_nerfed": 2, "game_mod_no_touching": 3, "game_mod_perpetual_motion": 4,
    "game_mod_pleb": 1, "game_mod_pogo": 2, "game_mod_points_b_gone": 1,
    "game_mod_puke_town": 2, "game_mod_ragdoll": 1, "game_mod_rise_from_your_graves": 2,
    "game_mod_sandstorm": 4, "game_mod_shady_business": 3, "game_mod_shrink_ray": 3,
    "game_mod_slo_thuggin": 4, "game_mod_spiritual_cleansing": 4, "game_mod_stop_drop_roll": 4,
    "game_mod_ugh_ice_level": 3, "game_mod_vengeful_spirits": 3, "game_mod_wolf_among_us": 1,
    "game_mod_xray_glasses": 2, "game_mod_yakety_hill": 3,
}

BINGO_SLOTS = (1, 2, 3, 4)

# The only mode allow-list decoded so far (`ModGroupComponent.mods` for Tag). The default and bitball
# lists exist in the templates but have not been transcribed, so they are not offered here.
POOLS = {"tag": GROUP_TAG}


def pool_for(mode):
    try:
        return list(POOLS[mode])
    except KeyError:
        raise KeyError("unknown mode %r; decoded modes: %s" % (mode, ", ".join(sorted(POOLS))))


def profile(mode="tag", window=None, audience=14, seed=1, rotation_seed=1,
            options=3, pack=None):
    """The effective stream profile: the knobs the engine runs with and the rules they imply.

    Intended for a tool or overlay that needs to show what the channel is doing without duplicating
    the catalogue. Every value here is read from the same inputs the service uses, so the profile
    cannot drift from behaviour. With a rules pack the pool, per-mod rules and poll window come from
    the pack (ordered by its `mods` list), and the output adds a `pack` description.
    """
    pool = pool_for(mode)
    if pack is not None:
        pool = list(pack.order)
        durations = [pack.duration(m) for m in pool]
        weights = [pack.weight(m) for m in pool]
        mods = [
            {"mod": m, "duration": pack.duration(m), "weight": pack.weight(m),
             "slot": pack.group(m)}
            for m in pool
        ]
        eff_window = pack.poll_window_seconds if window is None else window
    else:
        if window is None:
            window = 25
        durations = [CATALOGUE[m][0] for m in pool]
        weights = [CATALOGUE[m][1] for m in pool]
        mods = [
            {"mod": m, "duration": CATALOGUE[m][0], "weight": CATALOGUE[m][1],
             "slot": BINGO_GROUP[m]}
            for m in pool
        ]
        eff_window = window
    body = {
        "mode": mode,
        "window": eff_window,
        "audience": audience,
        "seed": seed,
        "rotation_seed": rotation_seed,
        "slots": list(BINGO_SLOTS),
        "rules": {
            "poll_options": options,
            "vote_window_seconds": eff_window,
            "rotation_uses_votes": False,
            "one_mod_per_slot": True,
            "no_immediate_repeat": True,
            "duration_seconds": {"min": min(durations), "max": max(durations)},
            "weight_range": {"min": min(weights), "max": max(weights)},
        },
        "pool_size": len(pool),
        "mods": mods,
    }
    if pack is not None:
        body["pack"] = pack.describe()
    return body




class Poll:
    """One vote over candidate mods, with an audience that votes over the window."""

    def __init__(self, poll_id, options, opened_at, duration, audience, rng,
                 pack=None):
        self.id = poll_id
        self.options = list(options)
        self.opened_at = opened_at
        self.duration = duration
        self.closed = False
        self.winner = None
        # Each simulated viewer has a vote time inside the window and a preference.
        self._votes = []  # (at, option)
        weights = [pack.weight(o) if pack is not None else CATALOGUE[o][1]
                   for o in self.options]
        for _ in range(audience):
            at = opened_at + rng.random() * duration
            # Bias the draw by template weight but keep it noisy, so a low-weight mod can win.
            pick = rng.choices(self.options, weights=[w * 0.7 + rng.random() * 0.6 for w in weights])[0]
            self._votes.append((at, pick))
        self._votes.sort()

    def tally(self, now):
        counts = {o: 0 for o in self.options}
        for at, option in self._votes:
            if at <= now:
                counts[option] += 1
        return counts

    def state(self, now):
        remaining = max(0, int(self.opened_at + self.duration - now))
        counts = self.tally(now)
        if remaining == 0 and not self.closed:
            self.closed = True
            self.winner = max(counts, key=lambda k: (counts[k], k))
        return {
            "poll_id": self.id,
            "options": list(self.options),
            "votes": counts,
            "remaining": remaining,
            "closed": self.closed,
            "winner": self.winner,
        }


def pick_options(rng, count=3, group=None, pack=None):
    """Weighted draw without replacement from a mode's allow-list or a rules pack."""
    if pack is None:
        pool = [m for m in (group or GROUP_TAG) if m in CATALOGUE]
    else:
        base = group if group is not None else pack.order
        pool = [m for m in base if pack.has_mod(m)]
    chosen = []
    while pool and len(chosen) < count:
        if pack is None:
            weights = [CATALOGUE[m][1] for m in pool]
        else:
            weights = [pack.weight(m) for m in pool]
        pick = rng.choices(pool, weights=weights)[0]
        chosen.append(pick)
        pool.remove(pick)
    return chosen


class StreamSession:
    """Owns the current poll for one channel."""

    def __init__(self, channel, seed=None, window=None, audience=14, pack=None):
        if window is None:
            window = pack.poll_window_seconds if pack is not None else 25
        self.channel = channel
        self.rng = random.Random(seed)
        self.window = window
        self.audience = audience
        self.pack = pack
        self.poll = None
        self._next_id = 1
        self.history = []
        # Requests reach one channel's session from parallel handler threads (`/poll`, `/vote`, `/mods`). The
        # vote list, the lazy poll creation and the `random.Random` draws are shared state; every other piece of
        # shared state in the mock is locked, so this one is too. No failure was reproduced without it (the GIL
        # makes these short sections atomic in practice), which is why it is documented as hardening.
        self._lock = threading.RLock()

    def start_poll(self, now, count=3, group=None):
        options = pick_options(self.rng, count, group, pack=self.pack)
        poll = Poll("p%d" % self._next_id, options, now, self.window, self.audience, self.rng,
                    pack=self.pack)
        self._next_id += 1
        self.poll = poll
        return poll

    def current(self, now):
        """The poll for this instant, starting one if none is open and the last one finished."""
        with self._lock:
            if self.poll is None:
                return self.start_poll(now)
            if self.poll.closed or now >= self.poll.opened_at + self.poll.duration:
                if self.poll.winner:
                    self.history.append(self.poll)
                return self.start_poll(now)
            return self.poll

    def state(self, now):
        with self._lock:
            return self.current(now).state(now)

    def submit(self, option, now):
        """A real player's vote counts once and only while the poll is open."""
        with self._lock:
            poll = self.current(now)
            if poll.closed or option not in poll.options:
                return False
            poll._votes.append((now, option))
            poll._votes.sort()
            return True


class AudienceSession:
    """An audience poll sequence with real votes, a lazy clock grid and a winner override.

    The session is pure state: callers pass the current time in, and no rotation object or global
    mock state is touched. Poll ids are ``a1``, ``a2``, ...; the poll grid advances lazily when a
    caller asks for the state at a later instant, closing each finished poll at its own boundary so
    a jumped clock produces the same sequence as a stepped one.
    """

    def __init__(self, channel, seed=1, window=None, audience=14, options=3,
                 pool=None, override=None, pack=None):
        if not isinstance(channel, str) or not channel.strip():
            raise ValueError("channel is required")
        if window is None:
            window = pack.poll_window_seconds if pack is not None else 25.0
        self.pack = pack
        try:
            window_ok = (not isinstance(window, bool)
                         and isinstance(window, (int, float))
                         and math.isfinite(window)
                         and window > 0)
        except (TypeError, OverflowError):
            window_ok = False
        if not window_ok:
            raise ValueError("window must be finite and greater than 0")
        if isinstance(audience, bool) or not isinstance(audience, int) or audience < 0:
            raise ValueError("audience must be 0 or greater")
        if isinstance(options, bool) or not isinstance(options, int) or options < 1:
            raise ValueError("options must be at least 1")
        self.channel = channel
        self.seed = seed
        self.window = float(window)
        self.audience = audience
        self.options = options
        self.pool = pool
        self.rng = random.Random(seed)
        self.poll = None
        self._next_id = 1
        self._votes = {}          # poll_id -> {voter: option}
        self.history = []         # bounded closed-poll summaries
        self.override = None
        self.max_steps = 10000
        self._lock = threading.RLock()
        if override is not None:
            self.override = self._validate_override(override)

    def _validate_override(self, value):
        if not isinstance(value, dict):
            raise ValueError("override must be a mapping")
        mod = value.get("mod")
        if self.pack is not None and self.pack.explicit:
            if not isinstance(mod, str) or not self.pack.has_mod(mod):
                raise ValueError("override mod is not in the active mod pack")
            expected_duration = self.pack.duration(mod)
            duration_error = "override duration must match the active mod pack"
        else:
            if not isinstance(mod, str) or mod not in CATALOGUE:
                raise ValueError("override mod is not catalogued")
            expected_duration = CATALOGUE[mod][0]
            duration_error = "override duration must match the catalogue"
        started = value.get("started_at")
        ends = value.get("ends_at")
        for name, number in (("started_at", started), ("ends_at", ends)):
            if isinstance(number, bool) or not isinstance(number, (int, float)):
                raise ValueError("override %s must be a number" % name)
            try:
                finite = math.isfinite(float(number))
            except OverflowError:      # an arbitrary-precision JSON integer larger than a float can hold
                finite = False
            if not finite:
                raise ValueError("override %s must be finite" % name)
        if not ends > started:
            raise ValueError("override ends_at must be after started_at")
        if abs((ends - started) - expected_duration) > 0.001:
            raise ValueError(duration_error)
        poll_id = value.get("poll_id", "")
        if poll_id is None:
            poll_id = ""
        if not isinstance(poll_id, str):
            raise ValueError("override poll_id must be a string")
        return {"mod": mod, "poll_id": poll_id,
                "started_at": float(started), "ends_at": float(ends)}

    def _duration(self, mod):
        if self.pack is not None and self.pack.explicit:
            return self.pack.duration(mod)
        return CATALOGUE[mod][0]

    def _new_poll(self, opened_at):
        base = self.pool or (self.pack.order if self.pack is not None else None)
        options = pick_options(self.rng, self.options, base, pack=self.pack)
        poll_id = "a%d" % self._next_id
        self._next_id += 1
        self.poll = Poll(poll_id, options, opened_at, self.window,
                         self.audience, self.rng, pack=self.pack)
        self._votes[poll_id] = {}
        return self.poll

    def _counts(self, poll, now):
        counts = poll.tally(now)
        for option in self._votes.get(poll.id, {}).values():
            if option in counts:
                counts[option] += 1
        return counts

    @staticmethod
    def _winner(counts):
        if not counts or not any(counts.values()):
            return None
        return max(counts, key=lambda option: (counts[option], option))

    def _close_poll(self, poll, closes_at):
        counts = self._counts(poll, closes_at)
        winner = self._winner(counts)
        poll.closed = True
        poll.winner = winner
        if winner is not None:
            self.override = {
                "mod": winner,
                "poll_id": poll.id,
                "started_at": closes_at,
                "ends_at": closes_at + self._duration(winner),
            }
        self.history.append({
            "poll_id": poll.id,
            "options": list(poll.options),
            "votes": dict(counts),
            "total_votes": sum(counts.values()),
            "winner": winner,
            "opens_at": poll.opened_at,
            "closes_at": closes_at,
        })
        self.history = self.history[-32:]
        self._votes.pop(poll.id, None)

    def _advance(self, now):
        if self.poll is None:
            self._new_poll(now)
            return
        steps = 0
        while now >= self.poll.opened_at + self.window:
            if steps >= self.max_steps:
                self._votes.pop(self.poll.id, None)
                self._new_poll(now)
                return
            closes_at = self.poll.opened_at + self.window
            self._close_poll(self.poll, closes_at)
            self._new_poll(closes_at)
            steps += 1

    def state(self, now, voter=None):
        with self._lock:
            self._advance(now)
            poll = self.poll
            closes_at = poll.opened_at + self.window
            counts = self._counts(poll, now)
            total = sum(counts.values())
            override = None
            if (self.override is not None
                    and self.override["started_at"] <= now < self.override["ends_at"]):
                override = dict(self.override)
            voted_for = None
            if voter is not None:
                voted_for = self._votes.get(poll.id, {}).get(voter)
            return {
                "poll": {
                    "poll_id": poll.id,
                    "options": list(poll.options),
                    "votes": counts,
                    "total_votes": total,
                    "leader": self._winner(counts),
                    "remaining": round(max(0.0, closes_at - now), 3),
                    "opens_at": poll.opened_at,
                    "closes_at": closes_at,
                    "closed": False,
                    "winner": None,
                },
                "override": override,
                "voted_for": voted_for,
            }

    def submit(self, option, now, voter, poll_id=None):
        with self._lock:
            self._advance(now)
            current_id = self.poll.id
            if poll_id is not None and poll_id != current_id:
                return {"accepted": False, "error": "poll changed",
                        "poll_id": current_id}
            if not isinstance(voter, str) or not voter:
                return {"accepted": False, "error": "viewer required",
                        "poll_id": current_id}
            if not isinstance(option, str) or option not in self.poll.options:
                return {"accepted": False, "error": "invalid option",
                        "poll_id": current_id}
            votes = self._votes.setdefault(current_id, {})
            previous = votes.get(voter)
            changed = previous != option
            votes[voter] = option
            return {"accepted": True, "changed": changed,
                    "poll_id": current_id}


class Rotation:
    """Timer-driven mod rotation with no vote: the algorithmic audience fills each bingo slot.

    One mod per slot, timed by the template's own `duration`, chosen by `weight`, never the mod that
    just left that slot, and never a mod already sitting in another slot. Slots fill lazily, so the
    rotation needs no background timer: ask it for the state at any `now` and it catches up in
    chronological order, which keeps a jumped clock identical to a stepped one.
    """

    def __init__(self, seed=None, pool=None, slots=BINGO_SLOTS, max_steps=10000,
                 pack=None):
        self.rng = random.Random(seed)
        self.pack = pack
        if pack is None:
            self.pool = [m for m in (GROUP_TAG if pool is None else pool)
                         if m in BINGO_GROUP]
        else:
            base = pack.order if pool is None else pool
            self.pool = [m for m in base
                         if m in BINGO_GROUP and pack.has_mod(m)]
        self.slots = {g: None for g in slots}  # g -> (mod, started_at, ends_at)
        self.max_steps = max_steps

    def _group(self, mod):
        return self.pack.group(mod) if self.pack is not None else BINGO_GROUP[mod]

    def _duration(self, mod):
        return self.pack.duration(mod) if self.pack is not None else CATALOGUE[mod][0]

    def _weight(self, mod):
        return self.pack.weight(mod) if self.pack is not None else CATALOGUE[mod][1]

    def _busy(self, slot, at):
        return {s[0] for g, s in self.slots.items()
                if g != slot and s is not None and s[2] > at}

    def _pick(self, slot, exclude, at):
        busy = self._busy(slot, at)
        candidates = [m for m in self.pool
                      if self._group(m) == slot and m != exclude and m not in busy]
        if not candidates:
            return None
        return self.rng.choices(
            candidates, weights=[self._weight(m) for m in candidates])[0]

    def _start(self, slot, mod, at):
        self.slots[slot] = (mod, at, at + self._duration(mod))

    def _advance(self, now):
        for slot in self.slots:
            if self.slots[slot] is None:
                mod = self._pick(slot, None, now)
                if mod is not None:
                    self._start(slot, mod, now)
        for _ in range(self.max_steps):
            due = [(s[2], slot) for slot, s in self.slots.items() if s is not None and s[2] <= now]
            if not due:
                return
            end, slot = min(due)
            previous = self.slots[slot][0]
            mod = self._pick(slot, previous, end)
            if mod is None:              # nothing legal left in this slot
                self.slots[slot] = None
            else:
                self._start(slot, mod, end)
        # A gap wider than max_steps * shortest duration re-rolls the card rather than stalling.
        for slot in self.slots:
            if self.slots[slot] is not None and self.slots[slot][2] <= now:
                mod = self._pick(slot, None, now)
                self.slots[slot] = None if mod is None else (mod, now, now + self._duration(mod))

    def state(self, now):
        self._advance(now)
        active = []
        for slot, entry in self.slots.items():
            if entry is None:
                continue
            mod, started_at, ends_at = entry
            active.append({
                "mod": mod,
                "slot": slot,
                "started_at": started_at,
                "ends_at": ends_at,
                "remaining": max(0, int(ends_at - now)),
                "duration": self._duration(mod),
            })
        active.sort(key=lambda a: a["slot"])
        return {"source": "rotation", "slots": active}

    def mods(self, now):
        return [a["mod"] for a in self.state(now)["slots"]]

    def active_slot(self, now):
        """The slot that most recently started and is still running, or None.

        The game applies one mod at a time, so a client that drives it needs a single id rather than the
        four concurrent slots. The most recently started running slot is the one a player would expect to
        see, and ties fall to the lower slot number so the answer is deterministic.
        """
        live = [slot for slot in self.state(now)["slots"] if slot["remaining"] > 0]
        if not live:
            return None
        return max(live, key=lambda slot: (slot["started_at"], -slot["slot"]))

