package io.github.bookofraj.approvalflow.expense;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.domain.Sort;

/** The {@code page} (from 0) and {@code size} query parameters. Clients can't choose the order. */
public record PageRequestParams(@Min(0) @Max(1_000_000) Integer page, @Min(1) @Max(100) Integer size) {

    private static final int DEFAULT_SIZE = 20;

    public PageRequestParams {
        page = page == null ? 0 : page;
        size = size == null ? DEFAULT_SIZE : size;
    }

    Pageable newestFirst() {
        return PageRequest.of(page, size, Sort.by(Sort.Direction.DESC, "id"));
    }
}
