#!/usr/bin/env bash
#
# Copyright 2025 coze-dev Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

set -ex

SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_PATH" || exit
cd ..
PROJECT_ABSOLUTE_PATH=$(pwd)
PROJECT_DIR=$(basename "$(pwd)")

if [ "$PROJECT_DIR" != "coze-studio" ]; then
    echo "请在 coze-studio 项目根目录下运行此脚本。 实际为 ${PROJECT_DIR}"
    exit 1
fi

cd docs/deploy/compose
sudo rm -rf tar
for x in atlas data nginx volumes conf; do
    sudo rm -rf $x
done
cd "${PROJECT_ABSOLUTE_PATH}"
sudo cp -r docker/atlas docs/deploy/compose/
sudo cp -r docker/data docs/deploy/compose/
sudo cp -r docker/nginx docs/deploy/compose/
sudo cp -r docker/volumes docs/deploy/compose/
sudo cp -r backend/conf docs/deploy/compose/

mkdir docs/deploy/compose/tar
cd docs/deploy/compose
for x in atlas data nginx volumes conf; do
    sudo tar -czf tar/$x.tar.gz $x
done
cd "${PROJECT_ABSOLUTE_PATH}"

exit 0
