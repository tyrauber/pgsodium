#include "pgsodium.h"

#ifdef _WIN32
#define X_OK 4
#define access _access
size_t getline(char **lineptr, size_t *n, FILE *stream)
{
	// We expect 64 bytes, allocate enough to be sure.
	const int BUFFERSIZE = 1024;
	char *buffer = malloc (BUFFERSIZE);
	if (fgets (buffer, BUFFERSIZE - 1 , stream) == NULL)
	{
		free (buffer);
		return -1;
	}
	*lineptr = buffer;
	size_t char_read = strlen (*lineptr);
	*n = char_read;
	return char_read;
}
#endif

PG_MODULE_MAGIC;

bytea      *pgsodium_secret_key;
static char *getkey_script = NULL;
static bool enable_event_trigger = true;

/*
 * Checking the syntax of the masking rules
 */
static void
pgsodium_object_relabel (const ObjectAddress * object, const char *seclabel)
{
	/* SECURITY LABEL FOR pgsodium ON COLUMN foo.bar IS NULL */
	if (seclabel == NULL)
		return;

	switch (object->classId)
	{
	  case RelationRelationId:

		  /* SECURITY LABEL FOR pgsodium ON TABLE ...' */
		  if (object->objectSubId == 0)
		  {
			  if (pg_strncasecmp (seclabel, "DECRYPT WITH VIEW", 17) == 0)
				  return;
			  ereport (ERROR,
				  (errcode (ERRCODE_INVALID_NAME),
					  errmsg ("'%s' is not a valid label for a table",
						  seclabel)));
		  }

		  /* SECURITY LABEL FOR pgsodium ON COLUMN t.i IS '...' */
		  if (pg_strncasecmp (seclabel, "ENCRYPT WITH", 12) == 0)
			  return;

		  ereport (ERROR,
			  (errcode (ERRCODE_INVALID_NAME),
				  errmsg ("'%s' is not a valid label for a column",
					  seclabel)));
		  break;

		  /* SECURITY LABEL FOR pgsodium ON ROLE sodium_user IS 'ACCESS' */
	  case AuthIdRelationId:
		  if (pg_strncasecmp (seclabel, "ACCESS", 6) == 0)
			  return;

		  ereport (ERROR,
			  (errcode (ERRCODE_INVALID_NAME),
				  errmsg ("'%s' is not a valid label for a role", seclabel)));
		  break;

		  /* /\* SECURITY LABEL FOR pgsodium ON SCHEMA public IS 'TRUSTED' *\/ */
		  /* case NamespaceRelationId: */
		  /*   if (!superuser()) */
		  /*     ereport(ERROR, */
		  /*         (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE), */
		  /*          errmsg("only superuser can set a pgsodium label for a schema"))); */

		  /*   if (pg_strcasecmp(seclabel,"TRUSTED") == 0) */
		  /*     return; */

		  /*   ereport(ERROR, */
		  /*     (errcode(ERRCODE_INVALID_NAME), */
		  /*      errmsg("'%s' is not a valid label for a schema", seclabel))); */
		  /*   break; */

		  /* everything else is unsupported */
	  default:
		  ereport (ERROR,
			  (errcode (ERRCODE_FEATURE_NOT_SUPPORTED),
				  errmsg
				  ("pgsodium provider does not support labels on this object")));
		  break;
	}

	ereport (ERROR,
		(errcode (ERRCODE_INVALID_NAME),
			errmsg ("'%s' is not a valid label", seclabel)));
}


/*
 * Track if pgsodium has been initialized to prevent double-init
 */
static bool pgsodium_initialized = false;
static bool pgsodium_label_provider_registered = false;

/*
 * Use the mobile-specific alias pgsodium_PG_init instead of _PG_init.
 * This avoids conflicts with other extensions that also define _PG_init
 * (like plpgsql) when statically linked.
 *
 * IMPORTANT: On mobile (iOS/Android), this function may be called during
 * different phases of PostgreSQL initialization. We must guard against:
 * 1. Being called before TopMemoryContext is initialized
 * 2. Being called multiple times
 * 3. Being called during initdb (before backend is ready)
 */
void
pgsodium_PG_init (void)
{
	FILE       *fp;
	char       *secret_buf = NULL;
	size_t      secret_len = 0;
	size_t      char_read;
	char       *path;
	char        sharepath[MAXPGPATH];

	fprintf(stderr, "[pgsodium] ========================================\n");
	fprintf(stderr, "[pgsodium] pgsodium_PG_init() ENTERED\n");
	fprintf(stderr, "[pgsodium]   pgsodium_initialized=%d\n", pgsodium_initialized);
	fprintf(stderr, "[pgsodium]   pgsodium_label_provider_registered=%d\n", pgsodium_label_provider_registered);
	fprintf(stderr, "[pgsodium]   TopMemoryContext=%p\n", (void*)TopMemoryContext);
	fprintf(stderr, "[pgsodium]   process_shared_preload_libraries_in_progress=%d\n",
			process_shared_preload_libraries_in_progress);
	fflush(stderr);

	/*
	 * Initialize libsodium if not already done.
	 * sodium_init() is safe to call multiple times - it returns 1 if already initialized.
	 * We track our own flag to avoid redundant log messages.
	 */
	if (!pgsodium_initialized)
	{
		if (sodium_init () == -1)
		{
			fprintf(stderr, "[pgsodium] ERROR: sodium_init() failed\n");
			fflush(stderr);
			elog (ERROR,
				"_PG_init: sodium_init() failed cannot initialize pgsodium");
			return;
		}
		fprintf(stderr, "[pgsodium] sodium_init() succeeded\n");
		fflush(stderr);
		pgsodium_initialized = true;
	}
	else
	{
		fprintf(stderr, "[pgsodium] libsodium already initialized, skipping sodium_init()\n");
		fflush(stderr);
	}

	/*
	 * CRITICAL: Only register the security label provider if TopMemoryContext
	 * is initialized. register_label_provider() uses MemoryContextSwitchTo()
	 * which will crash if TopMemoryContext is NULL.
	 *
	 * On mobile, this function may be called during initdb before the full
	 * PostgreSQL backend is ready. We defer label provider registration
	 * until we're sure the memory system is initialized.
	 *
	 * This function may be called multiple times:
	 * 1. During initdb (TopMemoryContext may be NULL) - defer registration
	 * 2. During CREATE EXTENSION pgsodium (TopMemoryContext valid) - register now
	 */
	if (TopMemoryContext != NULL && !pgsodium_label_provider_registered)
	{
		fprintf(stderr, "[pgsodium] TopMemoryContext is valid, registering label provider...\n");
		fprintf(stderr, "[pgsodium] Calling register_label_provider('pgsodium', %p)...\n",
				(void*)pgsodium_object_relabel);
		fflush(stderr);

		register_label_provider ("pgsodium", pgsodium_object_relabel);
		pgsodium_label_provider_registered = true;

		fprintf(stderr, "[pgsodium] register_label_provider() completed successfully\n");
		fflush(stderr);
	}
	else if (TopMemoryContext == NULL)
	{
		fprintf(stderr, "[pgsodium] WARNING: TopMemoryContext is NULL - deferring label provider registration\n");
		fprintf(stderr, "[pgsodium] This is expected during early initialization (e.g., initdb)\n");
		fflush(stderr);
	}
	else
	{
		fprintf(stderr, "[pgsodium] Label provider already registered, skipping\n");
		fflush(stderr);
	}

	// we're done if not preloaded
	if (!process_shared_preload_libraries_in_progress)
	{
		fprintf(stderr, "[pgsodium] Not in preload mode, returning early (this is OK)\n");
		fprintf(stderr, "[pgsodium] ========================================\n");
		fflush(stderr);
		return;
	}

    // Variable to enable/disable event trigger
	DefineCustomBoolVariable("pgsodium.enable_event_trigger",
							 "Variable to enable/disable event trigger that regenerates triggers and views.",
							 NULL,
							 &enable_event_trigger,
							 true,
							 PGC_USERSET, 0,
							 NULL, NULL, NULL);

    // try to get internal shared key
	path = (char *) palloc0 (MAXPGPATH);
	get_share_path (my_exec_path, sharepath);
	snprintf (path, MAXPGPATH, "%s/extension/%s", sharepath, PG_GETKEY_EXEC);

	DefineCustomStringVariable ("pgsodium.getkey_script",
		"path to script that returns pgsodium root key",
		NULL, &getkey_script, path, PGC_POSTMASTER, 0, NULL, NULL, NULL);

	if (access (getkey_script, X_OK) == -1)
	{
		if (errno == ENOENT)
			ereport(ERROR, (
				errmsg("The getkey script \"%s\" does not exists.", getkey_script),
				errdetail("The getkey script fetches the primary server secret key."),
				errhint("You might want to create it and/or set \"pgsodium.getkey_script\" to the correct path.")));
		else if (errno == EACCES)
			ereport(ERROR,
				errmsg("Permission denied for the getkey script \"%s\"",
					getkey_script));
		else
			ereport(ERROR,
				errmsg("Can not access getkey script \"%s\"", getkey_script));
		proc_exit (1);
	}

	if ((fp = popen (getkey_script, "r")) == NULL)
	{
		ereport(ERROR,
			errmsg("%s: could not launch shell command from", getkey_script));
		proc_exit (1);
	}

	if ((char_read = getline (&secret_buf, &secret_len, fp)) == -1)
	{
		ereport(ERROR, errmsg("unable to read secret key"));
		proc_exit (1);
	}

	if (secret_buf[char_read - 1] == '\n')
		secret_buf[char_read - 1] = '\0';

	secret_len = strlen (secret_buf);

	if (secret_len != 64)
	{
		ereport(ERROR, errmsg("invalid secret key"));
		proc_exit (1);
	}

	if (pclose (fp) != 0)
	{
		ereport(ERROR, errmsg( "%s: could not close shell command\n",
			PG_GETKEY_EXEC));
		proc_exit (1);
	}
	pgsodium_secret_key =
		sodium_malloc (crypto_sign_SECRETKEYBYTES + VARHDRSZ);

	if (pgsodium_secret_key == NULL)
	{
		ereport(ERROR, errmsg( "%s: sodium_malloc() failed\n", PG_GETKEY_EXEC));
		proc_exit (1);
	}

	hex_decode (secret_buf, secret_len, VARDATA (pgsodium_secret_key));
	sodium_memzero (secret_buf, secret_len);
	free (secret_buf);
	elog (LOG, "pgsodium primary server secret key loaded");

	fprintf(stderr, "[pgsodium] Preload initialization complete - secret key loaded\n");
	fprintf(stderr, "[pgsodium] ========================================\n");
	fflush(stderr);
}
