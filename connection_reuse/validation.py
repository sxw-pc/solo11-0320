"""Field checks for commands received as JSON."""


def text(value, field="identifier"):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} must be a nonempty string")
    return value


def integer(value, field="number", minimum=0):
    if type(value) is not int or not minimum <= value <= 2**63 - 1:
        raise ValueError(f"{field} must be an integer from {minimum} through 2^63-1")
    return value


def choice(value, options, field="choice"):
    if value not in options:
        raise ValueError(f"{field} must be one of {', '.join(options)}")
    return value


def distinct_strings(values, field="members"):
    if not isinstance(values, list) or not values:
        raise ValueError(f"{field} must be a nonempty list")
    checked = [text(value, field) for value in values]
    if len(set(checked)) != len(checked):
        raise ValueError(f"{field} contains duplicates")
    return checked
