"""Translation of Qdrant filters to the public-field filters of qdrant-sec."""

from collections.abc import Iterable, Mapping
from typing import Any, Union

from qdrant_client.http import models

PublicFilter = dict[str, Any]
FilterLike = Union[models.Filter, Mapping[str, Any]]


def to_public_filter(filter: FilterLike | None) -> PublicFilter | None:
    """Translate a Qdrant filter to the wire form of a qdrant-sec ``PublicFilter``.

    ``must``, ``should``, ``must_not``, nested filters, ``MatchValue``, ``MatchAny`` and
    ``Range`` are supported. Every other condition is refused, because qdrant-sec evaluates
    filters on the public fields of a record only: no condition is dropped or approximated.
    A mapping is taken as a filter that already has the wire form
    (``{"match": {"path": ..., "value": ...}}``, ``{"range": ...}``, ``{"and": [...]}``,
    ``{"or": [...]}``, ``{"not": ...}``).

    Raises:
        ValueError: the filter has a condition without an exact equivalent.
    """
    if filter is None:
        return None
    if isinstance(filter, Mapping):
        return dict(filter)
    clauses = _clauses(filter)
    return _all(clauses) if clauses else None


def _clauses(filter: models.Filter) -> list[PublicFilter]:
    if filter.min_should is not None:
        raise ValueError("qdrant-sec filters have no `min_should`")
    clauses = [_condition(c) for c in _as_list(filter.must)]
    should = [_condition(c) for c in _as_list(filter.should)]
    if should:
        clauses.append(_any(should))
    clauses.extend({"not": _condition(c)} for c in _as_list(filter.must_not))
    return clauses


def _condition(condition: Any) -> PublicFilter:
    if isinstance(condition, models.Filter):
        clauses = _clauses(condition)
        if not clauses:
            raise ValueError("a nested filter needs at least one condition")
        return _all(clauses)
    if isinstance(condition, models.FieldCondition):
        return _field(condition)
    raise ValueError(f"qdrant-sec filters do not support {type(condition).__name__}")


def _field(condition: models.FieldCondition) -> PublicFilter:
    # Whatever this version of the models can express and the code below does not read.
    for name in type(condition).__annotations__:
        if name not in ("key", "match", "range") and getattr(condition, name) is not None:
            raise ValueError(f"qdrant-sec filters do not support the condition `{name}`")
    clauses: list[PublicFilter] = []
    if condition.match is not None:
        clauses.append(_match(condition.key, condition.match))
    if condition.range is not None:
        clauses.extend(_range(condition.key, condition.range))
    if not clauses:
        raise ValueError(f"the condition on `{condition.key}` is empty")
    return _all(clauses)


def _match(path: str, match: Any) -> PublicFilter:
    if isinstance(match, models.MatchValue):
        return {"match": {"path": path, "value": match.value}}
    if isinstance(match, models.MatchAny):
        values = list(match.any)
        if not values:
            raise ValueError(f"the condition on `{path}` matches nothing")
        return _any([{"match": {"path": path, "value": v}} for v in values])
    # MatchExcept is not "not MatchAny": it needs the field to exist.
    raise ValueError(f"qdrant-sec filters do not support {type(match).__name__}")


def _range(path: str, bounds: Any) -> list[PublicFilter]:
    if not isinstance(bounds, models.Range):
        raise ValueError(f"qdrant-sec filters do not support {type(bounds).__name__}")
    clauses: list[PublicFilter] = []
    if bounds.gte is not None or bounds.lte is not None:
        clauses.append(_between(path, bounds.gte, bounds.lte))
    # The wire form only has inclusive bounds: "above x" is "from x, but not x".
    if bounds.gt is not None:
        clauses.append(_between(path, bounds.gt, None))
        clauses.append({"not": _between(path, bounds.gt, bounds.gt)})
    if bounds.lt is not None:
        clauses.append(_between(path, None, bounds.lt))
        clauses.append({"not": _between(path, bounds.lt, bounds.lt)})
    if not clauses:
        raise ValueError(f"the range on `{path}` has no bound")
    return clauses


def _between(path: str, gte: float | None, lte: float | None) -> PublicFilter:
    return {"range": {"path": path, "gte": gte, "lte": lte}}


def _all(clauses: list[PublicFilter]) -> PublicFilter:
    return clauses[0] if len(clauses) == 1 else {"and": clauses}


def _any(clauses: list[PublicFilter]) -> PublicFilter:
    return clauses[0] if len(clauses) == 1 else {"or": clauses}


def _as_list(conditions: Any) -> Iterable[Any]:
    if conditions is None:
        return []
    return conditions if isinstance(conditions, list) else [conditions]
