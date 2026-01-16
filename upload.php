<?php
session_start();

// CSRF token
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

$errors = [];
$success = '';

// Define upload directory
$upload_dir = __DIR__ . '/uploads/';
if (!is_dir($upload_dir)) {
    mkdir($upload_dir, 0755, true);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    // Verify CSRF token
    if (empty($_POST['csrf_token']) || !hash_equals($_SESSION['csrf_token'], $_POST['csrf_token'])) {
        $errors[] = 'Invalid form submission.';
    }

    // Handle file upload
    if (empty($_FILES['upload_file']['name'])) {
        $errors[] = 'Please select a file to upload.';
    } else {
        $file = $_FILES['upload_file'];
        $allowed_types = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf', 'text/plain'];
        $max_file_size = 10 * 1024 * 1024; // 10MB

        // Validate file
        if ($file['error'] === UPLOAD_ERR_OK) {
            // Additional validation for file type
            $file_ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
            $allowed_extensions = ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'txt'];
            
            if (!in_array($file_ext, $allowed_extensions)) {
                $errors[] = 'Only JPG, PNG, GIF, PDF, and TXT files are allowed.';
            } elseif (!in_array($file['type'], $allowed_types)) {
                $errors[] = 'Invalid file type.';
            } elseif ($file['size'] > $max_file_size) {
                $errors[] = 'File size must not exceed 10MB.';
            } else {
                // Generate unique filename
                $file_name = bin2hex(random_bytes(16)) . '.' . $file_ext;
                $file_path = 'uploads/' . $file_name;
                $full_path = $upload_dir . $file_name;

                // Move uploaded file
                if (move_uploaded_file($file['tmp_name'], $full_path)) {
                    $success = 'File uploaded successfully! File saved as: ' . htmlspecialchars($file_name);
                    // Regenerate CSRF token after successful action
                    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
                } else {
                    $errors[] = 'Failed to upload file. Please try again.';
                }
            }
        } elseif ($file['error'] === UPLOAD_ERR_INI_SIZE || $file['error'] === UPLOAD_ERR_FORM_SIZE) {
            $errors[] = 'File is too large. Maximum size is 10MB.';
        } elseif ($file['error'] === UPLOAD_ERR_PARTIAL) {
            $errors[] = 'File was only partially uploaded.';
        } elseif ($file['error'] === UPLOAD_ERR_NO_FILE) {
            $errors[] = 'No file was uploaded.';
        } else {
            $errors[] = 'File upload error occurred.';
        }
    }
}
?>
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Upload File — FastAction</title>
  <link rel="stylesheet" href="css/style.css">
</head>
<body>
  <div class="container">
    <h1>Upload File</h1>

    <?php if ($success): ?>
      <div class="notice success"><?php echo $success; ?></div>
    <?php endif; ?>

    <?php if (!empty($errors)): ?>
      <div class="notice error">
        <ul>
          <?php foreach ($errors as $e): ?>
            <li><?php echo htmlspecialchars($e); ?></li>
          <?php endforeach; ?>
        </ul>
      </div>
    <?php endif; ?>

    <form method="post" action="upload.php" novalidate enctype="multipart/form-data">
      <input type="hidden" name="csrf_token" value="<?php echo htmlspecialchars($_SESSION['csrf_token']); ?>">
      
      <label class="upload-label">
        <span class="upload-text">Choose File to Upload</span>
        <input type="file" name="upload_file" id="upload_file" accept=".jpg,.jpeg,.png,.gif,.pdf,.txt" style="display: none;">
        <span class="file-name" id="file-name">No file chosen</span>
      </label>

      <button type="submit" class="upload-button">Upload File</button>
    </form>

  </div>

  <script>
  (function(){
    const fileInput = document.getElementById('upload_file');
    const fileName = document.getElementById('file-name');
    const uploadLabel = document.querySelector('.upload-label');

    fileInput.addEventListener('change', function(e) {
      if (e.target.files.length > 0) {
        fileName.textContent = e.target.files[0].name;
        uploadLabel.classList.add('has-file');
      } else {
        fileName.textContent = 'No file chosen';
        uploadLabel.classList.remove('has-file');
      }
    });

    uploadLabel.addEventListener('click', function(e) {
      if (e.target !== fileInput) {
        fileInput.click();
      }
    });
  })();
  </script>
</body>
</html>
