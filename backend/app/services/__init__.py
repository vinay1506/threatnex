"""THREATNEX Backend — services package.

Contains business-logic services (analysis, detection, etc.) that are invoked
by API route handlers. Keeping business logic out of route handlers keeps the
handlers thin and the logic testable independently of HTTP.
"""
