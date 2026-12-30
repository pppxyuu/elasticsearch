/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */
package org.elasticsearch.xpack.security.authz;

import org.apache.lucene.document.Field;
import org.apache.lucene.document.FieldType;
import org.apache.lucene.document.StringField;
import org.apache.lucene.index.DirectoryReader;
import org.apache.lucene.index.IndexOptions;
import org.apache.lucene.index.IndexWriter;
import org.apache.lucene.index.IndexWriterConfig;
import org.apache.lucene.index.NoMergePolicy;
import org.apache.lucene.index.Term;
import org.apache.lucene.search.IndexSearcher;
import org.apache.lucene.search.TermQuery;
import org.apache.lucene.store.Directory;
import org.apache.lucene.util.IOUtils;
import org.elasticsearch.action.search.SearchType;
import org.elasticsearch.common.bytes.BytesArray;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.core.TimeValue;
import org.elasticsearch.index.mapper.KeywordFieldMapper;
import org.elasticsearch.index.mapper.NestedLookup;
import org.elasticsearch.index.query.SearchExecutionContext;
import org.elasticsearch.index.query.TermQueryBuilder;
import org.elasticsearch.index.shard.IndexShard;
import org.elasticsearch.index.shard.ShardId;
import org.elasticsearch.search.internal.AliasFilter;
import org.elasticsearch.search.internal.ContextIndexSearcher;
import org.elasticsearch.search.internal.SearchContext;
import org.elasticsearch.search.internal.ShardSearchRequest;
import org.elasticsearch.tasks.CancellableTask;
import org.elasticsearch.tasks.TaskCancelHelper;
import org.elasticsearch.tasks.TaskId;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.xpack.core.security.AuthorizedTermView;
import org.elasticsearch.xpack.core.security.SecurityContext;
import org.elasticsearch.xpack.core.security.SecurityExtension;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authz.accesscontrol.IndicesAccessControl;
import org.elasticsearch.xpack.core.security.authz.accesscontrol.IndicesAccessControl.IndexAccessControl;
import org.elasticsearch.xpack.core.security.authz.permission.DocumentPermissions;
import org.elasticsearch.xpack.core.security.authz.permission.FieldPermissions;
import org.elasticsearch.xpack.core.security.authz.permission.FieldPermissionsDefinition;
import org.elasticsearch.xpack.core.security.user.User;
import org.junit.After;
import org.junit.Before;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

public class AuthorizedTermListenerTests extends ESTestCase {
    // Mock the shard plumbing that normally requires a node. Permissions, searcher, task and segment are real.
    private final ThreadContext threadContext = new ThreadContext(Settings.EMPTY);
    private final SecurityContext security = new SecurityContext(Settings.EMPTY, threadContext);
    private final SearchContext context = mock(SearchContext.class, withSettings().useConstructor());
    private final ShardSearchRequest request = mock(ShardSearchRequest.class);
    private final CancellableTask task = new CancellableTask(1, "test", "search", "test", TaskId.EMPTY_TASK_ID, Map.of());
    private final TermQuery query = new TermQuery(new Term("kind", "red"));
    private Directory directory;
    private DirectoryReader reader;
    private ContextIndexSearcher searcher;

    @Before
    public void prepareSearch() throws IOException {
        directory = newDirectory();
        FieldType type = new FieldType(StringField.TYPE_NOT_STORED);
        type.setIndexOptions(IndexOptions.DOCS_AND_FREQS);
        type.setOmitNorms(false);
        try (IndexWriter writer = new IndexWriter(directory, new IndexWriterConfig())) {
            Field red = new Field("kind", "red", type);
            writer.addDocument(List.of(red, red));
            writer.addDocument(List.of(new Field("kind", "blue", type)));
            writer.addDocument(List.of(red));
            writer.forceMerge(1);
        }
        reader = DirectoryReader.open(directory);
        searcher = new ContextIndexSearcher(
            reader,
            IndexSearcher.getDefaultSimilarity(),
            IndexSearcher.getDefaultQueryCache(),
            IndexSearcher.getDefaultQueryCachingPolicy(),
            true
        );
        var shardId = new ShardId("test", "uuid", 0);
        var shard = mock(IndexShard.class);
        when(shard.shardId()).thenReturn(shardId);
        when(request.shardId()).thenReturn(shardId);
        when(request.numberOfShards()).thenReturn(1);
        when(request.searchType()).thenReturn(SearchType.QUERY_THEN_FETCH);
        when(request.getAliasFilter()).thenReturn(AliasFilter.EMPTY);
        var execution = mock(SearchExecutionContext.class);
        when(execution.nestedLookup()).thenReturn(NestedLookup.EMPTY);
        when(execution.getFieldType("kind")).thenReturn(new KeywordFieldMapper.KeywordFieldType("kind"));
        when(context.getSearchExecutionContext()).thenReturn(execution);
        when(context.request()).thenReturn(request);
        when(context.indexShard()).thenReturn(shard);
        when(context.searcher()).thenReturn(searcher);
        when(context.query()).thenReturn(query);
        when(context.getTask()).thenReturn(task);
        Authentication.newRealmAuthentication(new User("reader"), new Authentication.RealmRef("file", "file", "node"))
            .writeToContext(threadContext);
    }

    @After
    public void cleanupSearch() throws IOException {
        IOUtils.close(context, searcher, reader, directory);
    }

    private void grant(IndexAccessControl access) {
        security.putIndicesAccessControl(new IndicesAccessControl(true, Map.of("test", access)));
    }

    private void assertDeclined() {
        new AuthorizedTermListener(security, view -> fail("unexpected grant")).onPreQueryPhase(context);
    }

    public void testExtensionIsOptIn() {
        assertNull(new SecurityExtension() {}.getAuthorizedTermObserver());
    }

    public void testReadAndRelease() throws IOException {
        grant(IndexAccessControl.ALLOW_ALL);
        var retained = new AtomicReference<AuthorizedTermView>();
        int refs = reader.getRefCount();
        new AuthorizedTermListener(security, view -> {
            retained.set(view);
            try {
                expectThrows(IllegalStateException.class, view::nextDoc);
                assertEquals(searcher.count(query), view.seekExact());
                expectThrows(IllegalStateException.class, view::seekExact);
                assertEquals(0, view.nextDoc());
                assertEquals(2, view.frequency());
                var norms = reader.leaves().getFirst().reader().getNormValues("kind");
                assertTrue(norms.advanceExact(0));
                assertEquals(norms.longValue(), view.norm().orElseThrow());
                assertEquals(2, view.nextDoc());
                assertEquals(1, view.frequency());
                assertEquals(-1, view.nextDoc());
                assertEquals(-1, view.nextDoc());
                expectThrows(IllegalStateException.class, view::norm);
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }).onPreQueryPhase(context);
        assertNotNull(retained.get());
        expectThrows(IllegalStateException.class, retained.get()::nextDoc);
        assertEquals(refs, reader.getRefCount());
        assertEquals(2, searcher.count(query));
    }

    public void testMissingTermIsAnAuthorizedEmptyResult() {
        grant(IndexAccessControl.ALLOW_ALL);
        when(context.query()).thenReturn(new TermQuery(new Term("kind", "missing")));
        var called = new AtomicReference<AuthorizedTermView>();
        new AuthorizedTermListener(security, view -> {
            called.set(view);
            try {
                assertEquals(0, view.seekExact());
                assertEquals(-1, view.nextDoc());
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }).onPreQueryPhase(context);
        assertNotNull(called.get());
    }

    public void testMissingOrWrongIndexGrant() {
        assertDeclined();
        security.putIndicesAccessControl(new IndicesAccessControl(true, Map.of("other", IndexAccessControl.ALLOW_ALL)));
        assertDeclined();
    }

    public void testDocumentSecurity() {
        grant(new IndexAccessControl(null, DocumentPermissions.filteredBy(Set.of(new BytesArray("{\"match_all\":{}}")))));
        assertDeclined();
    }

    public void testFieldSecurity() {
        grant(new IndexAccessControl(new FieldPermissions(new FieldPermissionsDefinition(new String[] { "kind" }, null)), null));
        assertDeclined();
    }

    public void testAliasFilterWithUnrestrictedReader() {
        grant(IndexAccessControl.ALLOW_ALL);
        when(request.getAliasFilter()).thenReturn(AliasFilter.of(new TermQueryBuilder("tenant", "north"), "north"));
        assertDeclined();
    }

    public void testDeletedDocument() throws IOException {
        grant(IndexAccessControl.ALLOW_ALL);
        try (IndexWriter writer = new IndexWriter(directory, new IndexWriterConfig().setMergePolicy(NoMergePolicy.INSTANCE))) {
            writer.deleteDocuments(new Term("kind", "blue"));
        }
        try (var changed = DirectoryReader.openIfChanged(reader)) {
            assertTrue(changed.hasDeletions());
            try (
                var changedSearcher = new ContextIndexSearcher(
                    changed,
                    IndexSearcher.getDefaultSimilarity(),
                    IndexSearcher.getDefaultQueryCache(),
                    IndexSearcher.getDefaultQueryCachingPolicy(),
                    true
                )
            ) {
                when(context.searcher()).thenReturn(changedSearcher);
                assertDeclined();
            }
        }
    }

    public void testCancellationDuringCallback() {
        grant(IndexAccessControl.ALLOW_ALL);
        new AuthorizedTermListener(security, view -> {
            TaskCancelHelper.cancel(task, "cancelled");
            expectThrows(IllegalStateException.class, view::seekExact);
        }).onPreQueryPhase(context);
        assertTrue(task.isCancelled());
        assertDeclined();
    }

    public void testInvalidatedBindingCannotBeRestored() {
        grant(IndexAccessControl.ALLOW_ALL);
        var retained = new AtomicReference<AuthorizedTermView>();
        new AuthorizedTermListener(security, view -> {
            retained.set(view);
            try (var ignored = threadContext.stashContext()) {
                expectThrows(IllegalStateException.class, view::seekExact);
            }
            expectThrows(IllegalStateException.class, view::seekExact);
        }).onPreQueryPhase(context);
        assertNotNull(retained.get());
    }

    public void testExpiryDuringLookup() {
        grant(IndexAccessControl.ALLOW_ALL);
        when(context.timeout()).thenReturn(TimeValue.timeValueMillis(10));
        // Start, admission, pre-seek, post-seek. Do not publish even the document frequency.
        when(context.getRelativeTimeInMillis()).thenReturn(0L, 1L, 2L, 10L);
        var called = new AtomicReference<AuthorizedTermView>();
        new AuthorizedTermListener(security, view -> {
            called.set(view);
            expectThrows(IllegalStateException.class, view::seekExact);
            expectThrows(IllegalStateException.class, view::nextDoc);
        }).onPreQueryPhase(context);
        assertNotNull(called.get());
    }

    public void testViewIsConfinedToCallbackThread() {
        grant(IndexAccessControl.ALLOW_ALL);
        var otherThread = new AtomicReference<Thread>();
        new AuthorizedTermListener(security, view -> {
            Thread owner = Thread.currentThread();
            runInParallel(2, i -> {
                if (Thread.currentThread() != owner) {
                    otherThread.set(Thread.currentThread());
                    expectThrows(IllegalStateException.class, view::seekExact);
                }
            });
        }).onPreQueryPhase(context);
        assertNotNull(otherThread.get());
    }

    public void testClosedContext() {
        grant(IndexAccessControl.ALLOW_ALL);
        context.close();
        assertDeclined();
    }

    public void testDifferentReaderDuringCallback() throws IOException {
        grant(IndexAccessControl.ALLOW_ALL);
        try (
            var other = new ContextIndexSearcher(
                reader,
                IndexSearcher.getDefaultSimilarity(),
                IndexSearcher.getDefaultQueryCache(),
                IndexSearcher.getDefaultQueryCachingPolicy(),
                true
            )
        ) {
            assertNotSame(searcher.getIndexReader(), other.getIndexReader());
            var called = new AtomicReference<AuthorizedTermView>();
            new AuthorizedTermListener(security, view -> {
                called.set(view);
                when(context.searcher()).thenReturn(other);
                expectThrows(IllegalStateException.class, view::seekExact);
            }).onPreQueryPhase(context);
            assertNotNull(called.get());
        }
    }

    public void testMultipleShardsAndScrollDeclined() {
        grant(IndexAccessControl.ALLOW_ALL);
        when(request.numberOfShards()).thenReturn(2);
        assertDeclined();
        when(request.numberOfShards()).thenReturn(1);
        when(request.scroll()).thenReturn(TimeValue.timeValueMinutes(1));
        assertDeclined();
    }

    public void testExpiryAndObserverException() {
        grant(IndexAccessControl.ALLOW_ALL);
        when(context.timeout()).thenReturn(TimeValue.timeValueMillis(10));
        when(context.getRelativeTimeInMillis()).thenReturn(0L);
        var retained = new AtomicReference<AuthorizedTermView>();
        var failure = new IllegalArgumentException("observer failed");
        var listener = new AuthorizedTermListener(security, view -> {
            retained.set(view);
            throw failure;
        });
        assertSame(failure, expectThrows(IllegalArgumentException.class, () -> listener.onPreQueryPhase(context)));
        expectThrows(IllegalStateException.class, retained.get()::seekExact);
        when(context.getRelativeTimeInMillis()).thenReturn(0L, 10L);
        assertDeclined();
    }
}
