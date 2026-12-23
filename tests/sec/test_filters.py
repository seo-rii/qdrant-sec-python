import pytest

from qdrant_client import models
from qdrant_client.sec import to_public_filter


def match(path, value):
    return {"match": {"path": path, "value": value}}


def between(path, gte=None, lte=None):
    return {"range": {"path": path, "gte": gte, "lte": lte}}


def field(key, **condition):
    return models.FieldCondition(key=key, **condition)


LANG = field("lang", match=models.MatchValue(value="ko"))
YEAR = field("year", range=models.Range(gte=2000, lte=2010))


@pytest.mark.parametrize(
    "filter, expected",
    [
        (None, None),
        (models.Filter(), None),
        (models.Filter(must=[LANG]), match("lang", "ko")),
        (models.Filter(must=LANG), match("lang", "ko")),
        (
            models.Filter(must=[LANG, YEAR]),
            {"and": [match("lang", "ko"), between("year", 2000, 2010)]},
        ),
        (
            models.Filter(should=[LANG, YEAR], must_not=[LANG]),
            {
                "and": [
                    {"or": [match("lang", "ko"), between("year", 2000, 2010)]},
                    {"not": match("lang", "ko")},
                ]
            },
        ),
        (
            models.Filter(must=[models.Filter(must_not=[LANG])]),
            {"not": match("lang", "ko")},
        ),
        (
            models.Filter(must=[field("n", match=models.MatchAny(any=[1, 2]))]),
            {"or": [match("n", 1), match("n", 2)]},
        ),
        (
            models.Filter(must=[field("ok", match=models.MatchValue(value=True))]),
            match("ok", True),
        ),
        (
            models.Filter(must=[field("n", range=models.Range(gt=1))]),
            {"and": [between("n", gte=1), {"not": between("n", 1, 1)}]},
        ),
        (
            models.Filter(must=[field("n", range=models.Range(lt=1))]),
            {"and": [between("n", lte=1), {"not": between("n", 1, 1)}]},
        ),
        (match("lang", "ko"), match("lang", "ko")),
    ],
)
def test_translation(filter, expected):
    assert to_public_filter(filter) == expected


@pytest.mark.parametrize(
    "condition",
    [
        models.HasIdCondition(has_id=[1]),
        models.IsEmptyCondition(is_empty=models.PayloadField(key="a")),
        models.IsNullCondition(is_null=models.PayloadField(key="a")),
        models.HasVectorCondition(has_vector="v"),
        models.NestedCondition(nested=models.Nested(key="a", filter=models.Filter(must=[LANG]))),
        models.Filter(),
        field("a", match=models.MatchText(text="b")),
        field("a", match=models.MatchExcept(**{"except": ["b"]})),
        field("a", match=models.MatchAny(any=[])),
        field("a", values_count=models.ValuesCount(gte=1)),
        field("a", range=models.DatetimeRange(gte="2020-01-01T00:00:00Z")),
        field("a", range=models.Range()),
        field("a", is_null=False),
        field("a"),
    ],
)
def test_conditions_without_an_equivalent_are_refused(condition):
    for clause in ("must", "should", "must_not"):
        with pytest.raises(ValueError):
            to_public_filter(models.Filter(**{clause: [LANG, condition]}))


def test_min_should_is_refused():
    min_should = models.MinShould(conditions=[LANG, YEAR], min_count=1)
    with pytest.raises(ValueError):
        to_public_filter(models.Filter(min_should=min_should))
