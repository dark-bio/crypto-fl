// crypto-fl: cryptography primitives and wrappers
// Copyright 2026 Dark Bio AG. All rights reserved.
//
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

import 'package:darkbio_crypto/darkbio_crypto.dart' as darkbio_crypto;
import 'package:flutter/widgets.dart';

/// Loads the plugin's native library and runs an empty app.
void main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await darkbio_crypto.init();
  runApp(const SizedBox.shrink());
}
