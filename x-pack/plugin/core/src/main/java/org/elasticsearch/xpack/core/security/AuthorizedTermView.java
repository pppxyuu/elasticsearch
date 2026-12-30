/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */
package org.elasticsearch.xpack.core.security;

import java.io.IOException;
import java.util.OptionalLong;

/**
 * Read-only, single-pass view of the requested term on one leaf. Valid only on the
 * calling thread during the pre-query callback. The host owns the searcher and
 * closes the view on return. Consumers must discard results with the request.
 * No lookup is performed until the consumer calls {@link #seekExact()}.
 */
public interface AuthorizedTermView {

    /** Seek once and return the document frequency, or zero if the term is absent. */
    int seekExact() throws IOException;

    /** Return the next leaf-local document ID, or -1 at the end. */
    int nextDoc() throws IOException;

    /** Frequency in the current document, or one for a docs-only field. */
    int frequency() throws IOException;

    /** Encoded norm of the current document, empty if norms are unavailable. */
    OptionalLong norm() throws IOException;
}
