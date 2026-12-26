-- User ids refer to auth-service's database, so they can't be foreign keys.
CREATE TABLE expenses (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    employee_id BIGINT         NOT NULL,
    manager_id  BIGINT         NOT NULL,
    title       VARCHAR(100)   NOT NULL,
    description VARCHAR(1000),
    amount      NUMERIC(12, 2) NOT NULL,
    status      VARCHAR(20)    NOT NULL,
    created_at  TIMESTAMPTZ    NOT NULL,
    updated_at  TIMESTAMPTZ    NOT NULL,
    version     BIGINT         NOT NULL,
    CONSTRAINT ck_expenses_amount_positive CHECK (amount > 0),
    CONSTRAINT ck_expenses_status CHECK (status IN ('SUBMITTED', 'APPROVED', 'REJECTED', 'CANCELLED', 'PAID'))
);

CREATE INDEX ix_expenses_employee_id ON expenses (employee_id);
CREATE INDEX ix_expenses_manager_id ON expenses (manager_id);
CREATE INDEX ix_expenses_status ON expenses (status);

-- One row per status change. The first row, for the submission, has no from_status.
CREATE TABLE expense_history (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    expense_id  BIGINT      NOT NULL,
    from_status VARCHAR(20),
    to_status   VARCHAR(20) NOT NULL,
    actor_id    BIGINT      NOT NULL,
    comment     VARCHAR(500),
    created_at  TIMESTAMPTZ NOT NULL,
    CONSTRAINT fk_expense_history_expense FOREIGN KEY (expense_id) REFERENCES expenses (id)
);

CREATE INDEX ix_expense_history_expense_id ON expense_history (expense_id);
