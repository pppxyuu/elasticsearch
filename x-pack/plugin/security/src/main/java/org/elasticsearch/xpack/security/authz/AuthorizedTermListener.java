/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */
package org.elasticsearch.xpack.security.authz;

import org.apache.lucene.index.LeafReader;
import org.apache.lucene.index.NumericDocValues;
import org.apache.lucene.index.PostingsEnum;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.TermQuery;
import org.elasticsearch.action.search.SearchType;
import org.elasticsearch.index.mapper.KeywordFieldMapper;
import org.elasticsearch.index.mapper.NestedLookup;
import org.elasticsearch.index.shard.SearchOperationListener;
import org.elasticsearch.search.internal.AliasFilter;
import org.elasticsearch.search.internal.SearchContext;
import org.elasticsearch.xpack.core.security.AuthorizedTermView;
import org.elasticsearch.xpack.core.security.SecurityContext;
import org.elasticsearch.xpack.core.security.user.InternalUser;

import java.io.IOException;
import java.util.OptionalLong;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static org.elasticsearch.xpack.core.security.authz.AuthorizationServiceField.INDICES_PERMISSIONS_VALUE;

/** Optional, synchronous observation only. Elasticsearch still runs the query on the same searcher. */
public final class AuthorizedTermListener implements SearchOperationListener {
    private final SecurityContext security;
    private final Consumer<AuthorizedTermView> observer;

    public AuthorizedTermListener(SecurityContext security, Consumer<AuthorizedTermView> observer) {
        this.security = security;
        this.observer = observer;
    }

    @Override
    public void onPreQueryPhase(SearchContext context) {
        final var request = context.request();
        final var task = context.getTask();
        if (task == null
            || task.isCancelled()
            || context.isClosed()
            || request.numberOfShards() != 1
            || request.searchType() != SearchType.QUERY_THEN_FETCH
            || request.getClusterAlias() != null
            || request.readerId() != null
            || request.scroll() != null
            || request.getAliasFilter() != AliasFilter.EMPTY
            || context.parsedPostFilter() != null
            || context.indexShard().isSystem()
            || request.shardId().equals(context.indexShard().shardId()) == false) {
            return;
        }

        final var auth = security.getAuthentication();
        final var access = INDICES_PERMISSIONS_VALUE.get(security.getThreadContext());
        if (auth == null
            || auth.isCrossClusterAccess()
            || auth.getEffectiveSubject().getUser() instanceof InternalUser
            || access == null
            || access.isGranted() == false) {
            return;
        }
        final var grant = access.getIndexPermissions(request.shardId().getIndexName());
        if (grant == null
            || grant.getDocumentPermissions().hasDocumentLevelPermissions()
            || grant.getFieldPermissions().hasFieldLevelSecurity()) {
            return;
        }

        // Check the effective query after ES has added its alias, slice and nested filters.
        if (context.query() instanceof TermQuery query) {
            final var execution = context.getSearchExecutionContext();
            final var field = query.getTerm().field();
            if (field.startsWith("_")
                || execution.nestedLookup() != NestedLookup.EMPTY
                || (execution.getFieldType(field) instanceof KeywordFieldMapper.KeywordFieldType) == false) {
                return;
            }
            final var reader = context.searcher().getIndexReader();
            if (reader.leaves().size() != 1 || reader.hasDeletions()) {
                return;
            }
            final var leaf = reader.leaves().getFirst().reader();
            if (leaf.getLiveDocs() != null) {
                return;
            }

            // Bind this grant to the actual shard attempt. Never use a request header as identity.
            final long start = context.getRelativeTimeInMillis();
            final long timeout = context.timeout() == null ? -1 : context.timeout().millis();
            final BooleanSupplier valid = () -> context.isClosed() == false
                && context.getTask() == task
                && task.isCancelled() == false
                && context.request() == request
                && request.getAliasFilter() == AliasFilter.EMPTY
                && context.query() == query
                && context.searcher().getIndexReader() == reader
                && security.getAuthentication() == auth
                && INDICES_PERMISSIONS_VALUE.get(security.getThreadContext()) == access
                && (timeout < 0 || context.getRelativeTimeInMillis() - start < timeout);
            if (valid.getAsBoolean()) {
                final var view = new View(leaf, query.getTerm(), valid);
                try {
                    observer.accept(view);
                } finally {
                    view.invalidate();
                }
            }
        }
    }

    // Borrow the context's wrapped leaf only for the callback. No iterator escapes to the consumer.
    private static final class View implements AuthorizedTermView {
        private Thread owner = Thread.currentThread();
        private LeafReader leaf;
        private Term term;
        private BooleanSupplier valid;
        private PostingsEnum postings;
        private NumericDocValues norms;
        private boolean sought;
        private int doc = -1;

        View(LeafReader leaf, Term term, BooleanSupplier valid) {
            this.leaf = leaf;
            this.term = term;
            this.valid = valid;
        }

        private void check() {
            if (Thread.currentThread() != owner || valid == null) {
                throw new IllegalStateException("term view is outside its callback");
            }
            if (valid.getAsBoolean() == false) {
                invalidate();
                throw new IllegalStateException("term view expired");
            }
        }

        @Override
        public int seekExact() throws IOException {
            check();
            if (sought) {
                throw new IllegalStateException("term already sought");
            }
            sought = true;
            final var terms = leaf.terms(term.field());
            final var iterator = terms == null ? null : terms.iterator();
            int count = 0;
            if (iterator != null && iterator.seekExact(term.bytes())) {
                count = iterator.docFreq();
                postings = iterator.postings(null, PostingsEnum.FREQS);
                norms = leaf.getNormValues(term.field());
            }
            check();
            return count;
        }

        @Override
        public int nextDoc() throws IOException {
            check();
            if (sought == false) {
                throw new IllegalStateException("seek the requested term first");
            }
            if (postings != null) {
                doc = postings.nextDoc();
                if (doc == PostingsEnum.NO_MORE_DOCS) {
                    doc = -1;
                    postings = null;
                }
            }
            check();
            return doc;
        }

        private void checkPosition() {
            check();
            if (doc < 0) {
                throw new IllegalStateException("not positioned on a document");
            }
        }

        @Override
        public int frequency() throws IOException {
            checkPosition();
            final int frequency = postings.freq();
            check();
            return frequency;
        }

        @Override
        public OptionalLong norm() throws IOException {
            checkPosition();
            final var value = norms != null && norms.advanceExact(doc) ? OptionalLong.of(norms.longValue()) : OptionalLong.empty();
            check();
            return value;
        }

        private void invalidate() {
            owner = null;
            valid = null;
            leaf = null;
            term = null;
            postings = null;
            norms = null;
        }
    }
}
