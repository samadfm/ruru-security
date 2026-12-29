<script>
  let content = "<div>hello</div>";
</script>
<!-- ruleid: ruru-svelte-unsafe-html -->
{@html content}

<script>
  let content = "<div>hello</div>";
</script>
<!-- ok: ruru-svelte-unsafe-html -->
<div>{content}</div>

<script>
  let content = "test";
</script>
<!-- ok: ruru-svelte-unsafe-html -->
{@html content}

<!-- ok: ruru-svelte-unsafe-html -->
// B-006: Raw HTML injection ({@html ...}) is strictly forbidden