INSERT INTO roles (name)
VALUES ('EMPLOYEE'),
       ('MANAGER'),
       ('FINANCE'),
       ('ADMIN');

INSERT INTO permissions (name)
VALUES ('EXPENSE_CREATE'),
       ('EXPENSE_VIEW_OWN'),
       ('EXPENSE_VIEW_TEAM'),
       ('EXPENSE_VIEW_ALL'),
       ('EXPENSE_APPROVE'),
       ('EXPENSE_PAY'),
       ('USER_READ'),
       ('USER_MANAGE');

-- Subqueries return NULL for a misspelt name, so a typo fails on NOT NULL instead of being skipped.
INSERT INTO role_permissions (role_id, permission_id)
SELECT (SELECT id FROM roles WHERE name = grants.role),
       (SELECT id FROM permissions WHERE name = grants.permission)
FROM (VALUES ('EMPLOYEE', 'EXPENSE_CREATE'),
             ('EMPLOYEE', 'EXPENSE_VIEW_OWN'),
             ('MANAGER', 'EXPENSE_VIEW_TEAM'),
             ('MANAGER', 'EXPENSE_APPROVE'),
             ('FINANCE', 'EXPENSE_VIEW_ALL'),
             ('FINANCE', 'EXPENSE_PAY'),
             ('ADMIN', 'EXPENSE_VIEW_ALL'),
             ('ADMIN', 'USER_READ'),
             ('ADMIN', 'USER_MANAGE')) AS grants (role, permission);
