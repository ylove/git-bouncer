// Popular npm package names, used to spot typosquats ("expresss", "crossenv", "lodahs").
// Not exhaustive: a squat of a less popular package won't be caught by this list, but known-malicious
// packages are still caught by OSV. Additions welcome (keep it to widely depended-on packages).

export const POPULAR_NPM = new Set(`
react react-dom react-router react-router-dom react-native next vue vuex vue-router nuxt svelte @sveltejs/kit angular
@angular/core @angular/common @angular/cli preact solid-js astro remix @remix-run/react gatsby ember-source jquery
express koa fastify hapi @hapi/hapi nestjs @nestjs/core @nestjs/common restify connect body-parser cookie-parser cors helmet
morgan multer compression express-session passport passport-jwt jsonwebtoken bcrypt bcryptjs argon2 jose
lodash lodash-es underscore ramda immer immutable rxjs date-fns moment dayjs luxon uuid nanoid ms
axios node-fetch got superagent request undici ky cross-fetch isomorphic-fetch form-data qs query-string
chalk colors kleur picocolors ora inquirer prompts commander yargs minimist meow cac cli-progress boxen figlet
debug winston pino bunyan loglevel
dotenv dotenv-expand cross-env env-cmd config convict
typescript ts-node tsx tslib @types/node @types/react @types/express esbuild swc @swc/core babel-loader
@babel/core @babel/preset-env @babel/preset-react @babel/preset-typescript @babel/runtime core-js regenerator-runtime
webpack webpack-cli webpack-dev-server vite rollup parcel turbo nx lerna rimraf mkdirp glob fast-glob globby minimatch
chokidar nodemon concurrently npm-run-all husky lint-staged prettier eslint eslint-config-prettier eslint-plugin-react
eslint-plugin-import @typescript-eslint/parser @typescript-eslint/eslint-plugin stylelint
jest vitest mocha chai sinon ava tap supertest @testing-library/react @testing-library/jest-dom cypress playwright
@playwright/test puppeteer jsdom happy-dom nock msw
tailwindcss postcss autoprefixer sass less styled-components @emotion/react @emotion/styled classnames clsx
@mui/material @chakra-ui/react antd bootstrap framer-motion three d3 chart.js
mongoose mongodb mysql mysql2 pg sequelize typeorm prisma @prisma/client knex redis ioredis sqlite3 better-sqlite3
drizzle-orm firebase firebase-admin @supabase/supabase-js aws-sdk @aws-sdk/client-s3 @google-cloud/storage stripe twilio
socket.io socket.io-client ws graphql apollo-server @apollo/client graphql-tag
zod yup joi ajv class-validator validator
sharp jimp multer-s3 busboy formidable
fs-extra graceful-fs semver yaml js-yaml ini toml xml2js cheerio marked markdown-it highlight.js
openai @anthropic-ai/sdk langchain @langchain/core ai @modelcontextprotocol/sdk
electron electron-builder
async bluebird p-limit p-queue eventemitter3 events buffer process util path-browserify stream-browserify
crypto-js node-forge bn.js ethers web3 viem
http-proxy http-proxy-middleware serve-static express-rate-limit
open execa shelljs cross-spawn which
color colors colorette prompt prompts jsdoc tslint sqlite sqlite3 vue-demi mime mime-types send serve express-validator
node-sass sass-loader css-loader style-loader file-loader url-loader ts-loader ts-jest tsconfig-paths
`.trim().split(/\s+/))

// Common PyPI names, in normalized form. Kept static so the host can check names offline.
export const POPULAR_PYPI = new Set(`
requests urllib3 numpy pandas torch transformers fastapi pydantic flask django boto3 cryptography pyyaml
pillow scipy scikit-learn openai anthropic httpx aiohttp pytest sqlalchemy celery redis psycopg2 click rich
typer uvicorn langchain chromadb botocore certifi charset-normalizer idna six packaging setuptools wheel pip
python-dateutil pytz tzdata typing-extensions attrs cffi pycparser jinja2 markupsafe tqdm grpcio protobuf
google-api-core google-auth google-cloud-storage google-cloud-core google-cloud-bigquery google-api-python-client
googleapis-common-protos google-auth-oauthlib google-resumable-media grpcio-status google-crc32c rsa pyasn1
pyasn1-modules cachetools requests-oauthlib oauthlib requests-toolbelt s3transfer jmespath awscli aiobotocore
s3fs fsspec aiofiles multidict yarl aiosignal frozenlist async-timeout anyio sniffio h11 httpcore h2
websockets websocket-client starlette werkzeug itsdangerous blinker gunicorn python-dotenv python-multipart
orjson ujson jsonschema referencing jsonschema-specifications rpds-py jsonpatch jsonpointer msgpack
pydantic-core pydantic-settings annotated-types typing-inspection typing-inspect mypy mypy-extensions
black isort ruff flake8 pylint pre-commit virtualenv pipenv poetry uv build tomli toml platformdirs filelock
distlib importlib-metadata importlib-resources zipp pluggy iniconfig exceptiongroup pytest-cov pytest-asyncio
pytest-mock coverage hypothesis mock tox colorama pygments markdown markdown-it-py docutils sphinx
beautifulsoup4 soupsieve lxml html5lib selenium playwright scrapy twisted tornado twisted-iocpsupport
pyopenssl paramiko pynacl bcrypt pyjwt python-jose authlib passlib keyring pycryptodome defusedxml
matplotlib seaborn plotly bokeh dash streamlit gradio kiwisolver contourpy fonttools cycler pyparsing
sympy mpmath networkx joblib threadpoolctl xgboost lightgbm statsmodels numba llvmlite opencv-python
opencv-python-headless scikit-image imageio torchvision torchaudio tensorflow keras tensorboard jax jaxlib
safetensors tokenizers sentencepiece sentence-transformers huggingface-hub datasets accelerate diffusers
peft tiktoken langchain-core langchain-community langchain-openai langsmith llama-index ollama mistralai
cohere litellm instructor tenacity backoff regex nltk spacy gensim polars pyarrow duckdb dask distributed
pyspark apache-airflow snowflake-connector-python dbt-core databricks-sdk pymysql mysql-connector-python
psycopg psycopg2-binary alembic asyncpg pymongo motor elasticsearch opensearch-py sqlalchemy-utils
kombu billiard vine amqp flower pika confluent-kafka kafka-python azure-core azure-identity azure-storage-blob
kubernetes docker ansible ansible-core fabric pexpect psutil watchdog python-json-logger structlog loguru
sentry-sdk prometheus-client opentelemetry-api opentelemetry-sdk opentelemetry-proto opentelemetry-instrumentation
jupyter jupyterlab notebook ipython ipykernel nbformat traitlets jupyter-core tornado pyzmq debugpy
prompt-toolkit jedi decorator executing wcwidth python-slugify unidecode openpyxl xlsxwriter xlrd
`.trim().split(/\s+/))
